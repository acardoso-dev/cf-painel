// Visualizações de correlação: linha do tempo (filtrável por IP/ASN), grafo de relacionamento e mapa-múndi.
// Tudo sai de security_events no D1, com limites fixos para caber na cota do plano gratuito.

import type { Env } from "./env";
import { BLOCK_ACTIONS, CHALLENGE_ISSUED, FLAG, MITIGATION_ACTIONS, sqlList } from "./hunting";
import { tr } from "./i18n";
import { readRollupRange } from "./eventRollup";

const MIT = `e.action IN (${sqlList(MITIGATION_ACTIONS)})`;
const BLK = `e.action IN (${sqlList(BLOCK_ACTIONS)})`;
const CHI = `e.action IN (${sqlList(CHALLENGE_ISSUED)})`;
// Exportada (não só como SQL) porque eventRollup.ts precisa do mesmo cálculo em JS, sobre hunt_flags já
// computado em memória durante a sincronização — pra o rollup concordar exatamente com o que esta
// consulta acharia no D1.
export const GRAPH_SUSP_MASK = FLAG.TRAVERSAL | FLAG.SENSITIVE | FLAG.PAYLOAD | FLAG.SCANNER_UA;
const SUSP = `(COALESCE(e.hunt_flags,0) & ${GRAPH_SUSP_MASK}) > 0`;

const since = (hours: number) => new Date(Date.now() - hours * 3600_000).toISOString();
const IP_RE = /^[0-9a-fA-F:.]{2,45}$/;
const ASN_RE = /^(AS)?\d{1,10}$/i;

export function cleanIp(v: string | null): string | null {
  const s = (v ?? "").trim();
  if (!s) return null;
  if (!IP_RE.test(s)) throw Object.assign(new Error(tr("IP inválido.")), { status: 400 });
  return s;
}
export function cleanAsn(v: string | null): string | null {
  const s = (v ?? "").trim();
  if (!s) return null;
  if (!ASN_RE.test(s)) throw Object.assign(new Error(tr("ASN inválido (use só o número, ex.: 15169).")), { status: 400 });
  return s.replace(/^AS/i, "");
}

// ---------------------------------------------------------------- timeline

export async function timelineReport(env: Env, zoneId: string, o: { hours: number; ip: string | null; asn: string | null; action: string | null; limit: number }) {
  const t0 = since(o.hours);
  const where = ["e.zone_id = ?", "e.datetime >= ?"]; const bind: unknown[] = [zoneId, t0];
  if (o.ip) { where.push("e.client_ip = ?"); bind.push(o.ip); }
  if (o.asn) { where.push("e.client_asn = ?"); bind.push(o.asn); }
  if (o.action) { where.push("e.action = ?"); bind.push(o.action); }
  const W = where.join(" AND ");
  const bucketMs = o.hours <= 6 ? 5 * 60_000 : o.hours <= 48 ? 3600_000 : 86400_000;
  const bucketSec = Math.round(bucketMs / 1000);   // inteiro constante (não vem do usuário)
  const db = env.DB;
  const [events, series, totals] = await db.batch([
    db.prepare(`SELECT e.datetime, e.client_ip AS ip, e.client_asn AS asn, e.client_asn_desc AS asn_desc, e.country, e.host, e.method, e.path,
                       e.action, e.source, e.rule_id, e.description, e.edge_status, e.origin_status, e.user_agent, e.hunt_flags, e.mitre, e.hunt_match
                FROM security_events e WHERE ${W} ORDER BY e.datetime DESC LIMIT ?`).bind(...bind, o.limit),
    db.prepare(`SELECT CAST(strftime('%s', e.datetime) AS INTEGER) / ${bucketSec} AS bin, e.action AS action, COUNT(*) AS n
                FROM security_events e WHERE ${W} GROUP BY bin, e.action ORDER BY bin LIMIT 1500`).bind(...bind),
    db.prepare(`SELECT COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, COUNT(DISTINCT e.client_asn) AS asns, SUM(${MIT}) AS mitigated,
                       MIN(e.datetime) AS first, MAX(e.datetime) AS last FROM security_events e WHERE ${W}`).bind(...bind),
  ]);
  const t = (totals.results[0] ?? {}) as Record<string, unknown>;
  return {
    hours: o.hours, bucketSeconds: Math.round(bucketMs / 1000),
    filters: { ip: o.ip, asn: o.asn, action: o.action },
    totals: t,
    truncated: (events.results.length as number) >= o.limit,
    series: (series.results as any[]).map((r) => ({ t: new Date(Number(r.bin) * Math.round(bucketMs / 1000) * 1000).toISOString(), action: r.action, n: r.n })),
    events: events.results,
  };
}

// ---------------------------------------------------------------- grafo

export type NodeKind = "asn" | "ip" | "event" | "path";
export interface GNode { id: string; kind: NodeKind; label: string; sub?: string; n: number; blocked: number; suspicious: number; country?: string }
export interface GLink { source: string; target: string; n: number }

export const normPath = (p: string | null) => {
  const s = String(p ?? "/").split("?")[0].slice(0, 90) || "/";
  return s;
};

interface GraphRow {
  ip: string; asn: string | null; asn_desc: string | null; country: string | null; action: string | null;
  source: string | null; rule_id: string | null; rule_desc: string | null; host: string | null; path: string | null;
  n: number; blocked: number; suspicious: number;
}

/** Monta nós e arestas do grafo a partir de linhas já agrupadas por (ip, asn, ação, fonte, regra, host, path) —
 *  usado tanto pelo caminho vindo do D1 quanto pelo rollup do R2, que chegam no mesmo formato. */
function buildGraph(rows: GraphRow[], ipCount: number, hours: number, truncated: boolean) {
  const nodes = new Map<string, GNode>(); const links = new Map<string, GLink>();
  const node = (id: string, kind: NodeKind, label: string, r: { n: number; blocked: number; suspicious: number }, extra: Partial<GNode> = {}) => {
    const cur = nodes.get(id) ?? { id, kind, label, n: 0, blocked: 0, suspicious: 0, ...extra };
    cur.n += r.n; cur.blocked += Number(r.blocked || 0); cur.suspicious += Number(r.suspicious || 0);
    nodes.set(id, cur);
  };
  const link = (s: string, t: string, n: number) => {
    const k = `${s}>${t}`; const cur = links.get(k) ?? { source: s, target: t, n: 0 };
    cur.n += n; links.set(k, cur);
  };
  let events = 0;
  for (const r of rows) {
    events += r.n;
    const asnId = `asn:${r.asn ?? "?"}`, ipId = `ip:${r.ip}`;
    const evLabel = r.rule_desc ? String(r.rule_desc).slice(0, 48) : (r.rule_id ? String(r.rule_id).slice(0, 12) : String(r.source ?? ""));
    const evId = `ev:${r.action}|${r.rule_id ?? r.source ?? ""}`;
    const pathId = `path:${r.host ?? ""}${normPath(r.path)}`;
    const m = { n: r.n, blocked: r.blocked, suspicious: r.suspicious };
    node(asnId, "asn", r.asn ? `AS${r.asn}` : "ASN ?", m, { sub: r.asn_desc ?? undefined, country: r.country ?? undefined });
    node(ipId, "ip", r.ip, m, { country: r.country ?? undefined, sub: r.country ?? undefined });
    node(evId, "event", `${r.action}${evLabel ? " · " + evLabel : ""}`, m, { sub: r.source ?? undefined });
    node(pathId, "path", normPath(r.path), m, { sub: r.host ?? undefined });
    link(asnId, ipId, r.n); link(ipId, evId, r.n); link(evId, pathId, r.n);
  }
  return { hours, truncated, totals: { ips: ipCount, events }, nodes: [...nodes.values()], links: [...links.values()] };
}

/** Cadeia Atacante (ASN → IP) → Evento (ação + regra) → Alvo (host + path). Sem filtro de IP/ASN, tenta
 *  primeiro o rollup diário do R2 (eventRollup.ts) — zero leitura no D1; se não tiver cobertura completa
 *  pro período, cai pro SQL ao vivo de sempre. */
export async function graphReport(env: Env, zoneId: string, o: { hours: number; ip: string | null; asn: string | null; maxIps: number; minEvents: number }) {
  const t0 = since(o.hours);
  if (!o.ip && !o.asn) {
    const fromRollup = await graphFromRollup(env, zoneId, o, t0);
    if (fromRollup) return fromRollup;
  }
  const db = env.DB;
  const where = ["e.zone_id = ?", "e.datetime >= ?"]; const bind: unknown[] = [zoneId, t0];
  if (o.ip) { where.push("e.client_ip = ?"); bind.push(o.ip); }
  if (o.asn) { where.push("e.client_asn = ?"); bind.push(o.asn); }
  const W = where.join(" AND ");

  // 1) IPs mais ativos (o grafo mostra só os N principais, para continuar legível)
  const top = (await db.prepare(
    `SELECT e.client_ip AS ip FROM security_events e WHERE ${W} GROUP BY e.client_ip HAVING COUNT(*) >= ? ORDER BY COUNT(*) DESC LIMIT ?`,
  ).bind(...bind, o.minEvents, o.maxIps).all<{ ip: string }>()).results.map((r) => r.ip);
  if (!top.length) return { hours: o.hours, nodes: [] as GNode[], links: [] as GLink[], truncated: false, totals: { ips: 0, events: 0 } };

  // 2) tudo o que esses IPs fizeram, agrupado
  const ph = top.map(() => "?").join(",");
  const rows = (await db.prepare(
    `SELECT e.client_ip AS ip, e.client_asn AS asn, e.client_asn_desc AS asn_desc, e.country, e.action, e.source, e.rule_id, e.description AS rule_desc,
            e.host, e.path, COUNT(*) AS n, SUM(${BLK}) AS blocked, SUM(${SUSP}) AS suspicious
     FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? AND e.client_ip IN (${ph})
     GROUP BY e.client_ip, e.client_asn, e.action, e.source, e.rule_id, e.host, e.path
     ORDER BY n DESC LIMIT 1200`,
  ).bind(zoneId, t0, ...top).all<GraphRow>()).results;

  return buildGraph(rows, top.length, o.hours, rows.length >= 1200);
}

/** Caminho rápido: soma o rollup diário do R2 no lugar das duas varreduras do D1. Retorna null (e quem
 *  chamou cai pro SQL) se não houver cobertura completa do período — ver readRollupRange. */
async function graphFromRollup(env: Env, zoneId: string, o: { hours: number; maxIps: number; minEvents: number }, t0: string) {
  const rows = await readRollupRange(env, zoneId, Date.parse(t0), Date.now());
  if (!rows) return null;

  // Top IPs (mesmo critério da consulta 1 do caminho SQL: soma por IP, piso de eventos, top N).
  const byIp = new Map<string, number>();
  for (const r of rows) byIp.set(r.ip, (byIp.get(r.ip) ?? 0) + r.n);
  const top = [...byIp.entries()].filter(([, n]) => n >= o.minEvents).sort((a, b) => b[1] - a[1]).slice(0, o.maxIps).map(([ip]) => ip);
  if (!top.length) return { hours: o.hours, nodes: [] as GNode[], links: [] as GLink[], truncated: false, totals: { ips: 0, events: 0 } };

  const topSet = new Set(top);
  const detailed: GraphRow[] = rows.filter((r) => topSet.has(r.ip)).map((r) => ({
    ip: r.ip, asn: r.asn, asn_desc: r.asnDesc, country: r.country, action: r.action, source: r.source,
    rule_id: r.ruleId, rule_desc: r.ruleDesc, host: r.host, path: r.path, n: r.n, blocked: r.blocked, suspicious: r.suspicious,
  })).sort((a, b) => b.n - a.n).slice(0, 1200);
  return buildGraph(detailed, top.length, o.hours, detailed.length >= 1200);
}

// ---------------------------------------------------------------- mapa

export async function geoReport(env: Env, zoneId: string, o: { hours: number; country: string | null }) {
  const t0 = since(o.hours); const db = env.DB;
  if (o.country) return { hours: o.hours, countries: [], asns: [], detail: await geoDetail(env, zoneId, t0, o.country) };
  const countries = await db.prepare(
    `SELECT e.country AS cc, COUNT(*) AS n, SUM(${BLK}) AS blocked, SUM(${CHI}) AS challenged, SUM(${MIT}) AS mitigated, SUM(${SUSP}) AS suspicious,
            COUNT(DISTINCT e.client_ip) AS ips, COUNT(DISTINCT e.client_asn) AS asns
     FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? AND e.country IS NOT NULL AND e.country <> ''
     GROUP BY e.country ORDER BY n DESC LIMIT 300`,
  ).bind(zoneId, t0).all();
  const asns = await db.prepare(
    `SELECT e.client_asn AS asn, MAX(e.client_asn_desc) AS desc, MAX(e.country) AS cc, COUNT(*) AS n, SUM(${BLK}) AS blocked, COUNT(DISTINCT e.client_ip) AS ips
     FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? GROUP BY e.client_asn ORDER BY n DESC LIMIT 12`,
  ).bind(zoneId, t0).all();
  return { hours: o.hours, countries: countries.results, asns: asns.results, detail: null };
}

async function geoDetail(env: Env, zoneId: string, t0: string, country: string) {
  const db = env.DB;
  const [ips, paths, asnc] = await db.batch([
    db.prepare(`SELECT e.client_ip AS ip, MAX(e.client_asn) AS asn, COUNT(*) AS n, SUM(${BLK}) AS blocked, SUM(${SUSP}) AS suspicious, MAX(e.datetime) AS last
                FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? AND e.country = ? GROUP BY e.client_ip ORDER BY n DESC LIMIT 10`).bind(zoneId, t0, country),
    db.prepare(`SELECT e.path AS path, COUNT(*) AS n FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? AND e.country = ? GROUP BY e.path ORDER BY n DESC LIMIT 8`).bind(zoneId, t0, country),
    db.prepare(`SELECT e.client_asn AS asn, MAX(e.client_asn_desc) AS desc, COUNT(*) AS n FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? AND e.country = ? GROUP BY e.client_asn ORDER BY n DESC LIMIT 6`).bind(zoneId, t0, country),
  ]);
  return { country, ips: ips.results, paths: paths.results, asns: asnc.results };
}
