// Incidentes no estilo Microsoft Defender XDR, montados a partir dos eventos de segurança da borda.
//
// Dois critérios de correlação (os dois rodam):
//  - kind 'ip'        → um IP atacante com sinal de ataque ou volume alto
//  - kind 'campaign'  → mesmo ASN + mesma ferramenta/user-agent vindo de 3+ IPs (campanha que troca de IP)
//
// A correlação roda na coleta do início de cada hora, sobre os eventos novos desde a última vez,
// e só grava incidentes novos ou alterados (custo baixo de escrita).

import { findTrusted } from "../shared/trusted";
import { loadTrusted } from "./trusted";
import type { Env } from "./env";
import { nowIso } from "./env";
import { FLAG, MITIGATION_ACTIONS, TECHNIQUES, sqlList, uaTool } from "./hunting";
import { guardReport, type Meter } from "./usage";
import { backfillHunting } from "./sync";
import { tr } from "./i18n";

const MIT = `e.action IN (${sqlList(MITIGATION_ACTIONS)})`;
const F = (f: number) => `(COALESCE(e.hunt_flags,0) & ${f}) > 0`;
const SUSP_FLAGS = FLAG.TRAVERSAL | FLAG.SENSITIVE | FLAG.PAYLOAD | FLAG.SCANNER_UA;
const ORIGIN_OK = "(e.origin_status BETWEEN 200 AND 299)";
const SEV_RANK: Record<string, number> = { "Crítica": 4, "Alta": 3, "Média": 2, "Baixa": 1 };
const MAX_PER_RUN = 100;

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" } });

const minEvents = (env: Env) => Number(env.INCIDENT_MIN_EVENTS || 50) || 50;
const parseList = (s: string | null | undefined): string[] => { try { return JSON.parse(s || "[]"); } catch { return []; } };
const union = (a: string[], b: string[], max: number) => [...new Set([...a, ...b])].slice(0, max);

interface IpAgg {
  ip: string; events: number; mitigated: number; not_mitigated: number; payload: number; sensitive: number;
  scanner: number; login: number; exposed: number; first: string; last: string; asn: string | null;
  asn_desc: string | null; country: string | null; hosts: string | null; mitre: string | null; ua: string | null;
}

interface Candidate {
  kind: "ip" | "campaign"; key: string; title: string; severity: string;
  first: string; last: string; events: number; mitigated: number; not_mitigated: number; exposed: number;
  ips: string[]; hosts: string[]; techniques: string[]; asn: string | null; asn_desc: string | null;
  country: string | null; tool: string | null;
}

function severityOf(a: { not_mitigated: number; payload: number; exposed: number; sensitive: number; scanner: number }) {
  if ((a.not_mitigated > 0 && a.payload > 0) || a.exposed > 0) return "Crítica";
  if (a.not_mitigated > 0 && a.sensitive > 0) return "Alta";
  if (a.scanner > 0 || a.sensitive > 0 || a.payload > 0) return "Média";
  return "Baixa";
}

function techniquesOf(a: { mitre: string | null; login: number; events: number }, env: Env) {
  const t = new Set(String(a.mitre || "").split(",").filter(Boolean));
  if (a.login >= 20) t.add("T1110");
  if (a.events >= minEvents(env) * 4) t.add("T1499");
  return [...t];
}

function describe(kind: "ip" | "campaign", a: { techniques: string[]; key: string; tool: string | null; ipCount: number; asn_desc: string | null }) {
  const names = a.techniques.map((t) => TECHNIQUES[t]?.name).filter(Boolean);
  const what = names.length ? names.slice(0, 2).join(tr(" e ")) : tr("Atividade suspeita");
  if (kind === "ip") return tr("{0} a partir de {1}", [what, a.key]);
  return tr("{0}: campanha de {1} IPs ({2}{3})", [what, a.ipCount, a.asn_desc || "ASN " + a.key.split("|")[0], a.tool ? ", " + a.tool : ""]);
}

// ===================================================================== correlação

export async function correlateZone(env: Env, zoneId: string, m?: Meter) {
  const db = env.DB;
  const state = await db.prepare("SELECT last_ts FROM sync_state WHERE zone_id = ? AND kind = 'correlate'").bind(zoneId)
    .first<{ last_ts: string | null }>();
  const to = new Date(Date.now() - 60_000).toISOString();
  const from = state?.last_ts ?? new Date(Date.now() - 24 * 3600_000).toISOString();
  if (from >= to) return { created: 0, updated: 0 };

  const allRows = (await db.prepare(
    `SELECT e.client_ip AS ip, COUNT(*) AS events, TOTAL(${MIT}) AS mitigated, TOTAL(NOT ${MIT}) AS not_mitigated,
       TOTAL(${F(FLAG.PAYLOAD | FLAG.TRAVERSAL)}) AS payload, TOTAL(${F(FLAG.SENSITIVE)}) AS sensitive,
       TOTAL(${F(FLAG.SCANNER_UA)}) AS scanner, TOTAL(${F(FLAG.LOGIN)}) AS login,
       TOTAL(${F(SUSP_FLAGS)} AND ${ORIGIN_OK}) AS exposed,
       MIN(e.datetime) AS first, MAX(e.datetime) AS last, MAX(e.client_asn) AS asn, MAX(e.client_asn_desc) AS asn_desc,
       MAX(e.country) AS country, GROUP_CONCAT(DISTINCT e.host) AS hosts, GROUP_CONCAT(DISTINCT e.mitre) AS mitre,
       MAX(e.user_agent) AS ua
     FROM security_events e
     WHERE e.zone_id = ? AND e.datetime > ? AND e.datetime <= ? AND e.client_ip IS NOT NULL
     GROUP BY e.client_ip`,
  ).bind(zoneId, from, to).all<IpAgg>()).results;

  // Inventário confiável: "skip" some da correlação; "downgrade" fica fora de campanhas e vira severidade Baixa.
  const trusted = await loadTrusted(env);
  const tmode = (r: IpAgg) => findTrusted(trusted, r.ip, r.asn)?.mode;
  const rows = allRows.filter((r) => tmode(r) !== "skip");
  const cands: Candidate[] = [];
  const minEv = minEvents(env);

  // 1) campanhas: mesmo ASN + mesma ferramenta, 3+ IPs, com algum sinal de ataque
  const groups = new Map<string, IpAgg[]>();
  for (const r of rows) {
    const tool = uaTool(r.ua);
    if (!r.asn || !tool || tmode(r)) continue;
    const k = `${r.asn}|${tool}`;
    groups.set(k, [...(groups.get(k) || []), r]);
  }
  for (const [k, list] of groups) {
    if (list.length < 3) continue;
    const sum = (f: keyof IpAgg) => list.reduce((s, r) => s + Number(r[f] || 0), 0);
    const agg = {
      events: sum("events"), mitigated: sum("mitigated"), not_mitigated: sum("not_mitigated"), payload: sum("payload"),
      sensitive: sum("sensitive"), scanner: sum("scanner"), login: sum("login"), exposed: sum("exposed"),
      mitre: list.map((r) => r.mitre).filter(Boolean).join(","),
    };
    if (agg.payload + agg.sensitive + agg.scanner + agg.exposed === 0 && agg.login < 20) continue;
    const techniques = techniquesOf(agg, env);
    const tool = k.split("|")[1];
    cands.push({
      kind: "campaign", key: k,
      title: describe("campaign", { techniques, key: k, tool, ipCount: list.length, asn_desc: list[0].asn_desc }),
      severity: severityOf(agg), first: list.map((r) => r.first).sort()[0], last: list.map((r) => r.last).sort().at(-1)!,
      events: agg.events, mitigated: agg.mitigated, not_mitigated: agg.not_mitigated, exposed: agg.exposed,
      ips: list.sort((a, b) => b.events - a.events).map((r) => r.ip).slice(0, 50),
      hosts: [...new Set(list.flatMap((r) => String(r.hosts || "").split(",").filter(Boolean)))].slice(0, 20),
      techniques, asn: list[0].asn, asn_desc: list[0].asn_desc, country: list[0].country, tool,
    });
  }

  // 2) por IP — um IP que já está numa campanha só vira incidente próprio se for Crítico ou Alto
  const inCampaign = new Set(cands.filter((c) => c.kind === "campaign").flatMap((c) => c.ips));
  for (const r of rows) {
    const strong = r.payload > 0 || r.sensitive > 0 || r.scanner > 0 || r.exposed > 0;
    if (!strong && r.events < minEv && r.login < 20) continue;
    const techniques = techniquesOf(r, env);
    if (inCampaign.has(r.ip) && SEV_RANK[severityOf(r)] < SEV_RANK["Alta"]) continue;
    cands.push({
      kind: "ip", key: r.ip, title: describe("ip", { techniques, key: r.ip, tool: uaTool(r.ua), ipCount: 1, asn_desc: r.asn_desc }),
      severity: tmode(r) === "downgrade" ? "Baixa" : severityOf(r), first: r.first, last: r.last, events: r.events, mitigated: r.mitigated,
      not_mitigated: r.not_mitigated, exposed: r.exposed, ips: [r.ip], hosts: String(r.hosts || "").split(",").filter(Boolean),
      techniques, asn: r.asn, asn_desc: r.asn_desc, country: r.country, tool: uaTool(r.ua),
    });
  }

  cands.sort((a, b) => (SEV_RANK[b.severity] - SEV_RANK[a.severity]) || b.events - a.events);
  const picked = cands.slice(0, MAX_PER_RUN);

  // Incidentes abertos da zona com atividade nas últimas 24 h (um único SELECT).
  const open = new Map<string, any>();
  for (const r of (await db.prepare(
    `SELECT * FROM incidents WHERE zone_id = ? AND status <> 'resolved' AND last_seen >= ?`,
  ).bind(zoneId, new Date(Date.now() - 24 * 3600_000).toISOString()).all<any>()).results) {
    open.set(`${r.kind}|${r.corr_key}`, r);
  }

  const now = nowIso();
  const stmts: D1PreparedStatement[] = [];
  let created = 0, updated = 0;
  for (const c of picked) {
    const ex = open.get(`${c.kind}|${c.key}`);
    if (ex) {
      const sev = SEV_RANK[c.severity] > SEV_RANK[ex.severity] ? c.severity : ex.severity;
      const ips = union(parseList(ex.ips_json), c.ips, 50);
      const techniques = union(String(ex.techniques || "").split(",").filter(Boolean), c.techniques, 10);
      stmts.push(db.prepare(
        `UPDATE incidents SET severity = ?, last_seen = ?, events = events + ?, mitigated = mitigated + ?,
           not_mitigated = not_mitigated + ?, exposed = exposed + ?, ip_count = ?, ips_json = ?, hosts_json = ?,
           techniques = ?, title = ?, status = CASE WHEN status = 'new' THEN 'new' ELSE 'active' END, updated_at = ?
         WHERE id = ?`,
      ).bind(sev, c.last > ex.last_seen ? c.last : ex.last_seen, c.events, c.mitigated, c.not_mitigated, c.exposed,
        c.kind === "campaign" ? Math.max(ex.ip_count, ips.length) : 1, JSON.stringify(ips),
        JSON.stringify(union(parseList(ex.hosts_json), c.hosts, 20)), techniques.join(","),
        c.kind === "campaign" ? describe("campaign", { techniques, key: c.key, tool: c.tool, ipCount: ips.length, asn_desc: c.asn_desc }) : ex.title,
        now, ex.id));
      if (sev !== ex.severity) {
        stmts.push(db.prepare("INSERT INTO incident_activity (incident_id, at, actor, type, text) VALUES (?,?,?,?,?)")
          .bind(ex.id, now, "sistema", "updated", tr("Severidade elevada de {0} para {1} por nova atividade.", [ex.severity, sev])));
      }
      updated++;
    } else {
      stmts.push(db.prepare(
        `INSERT INTO incidents (zone_id, kind, corr_key, title, severity, status, first_seen, last_seen, events, mitigated,
           not_mitigated, exposed, ip_count, ips_json, hosts_json, techniques, asn, asn_desc, country, tool, created_at, updated_at)
         VALUES (?,?,?,?,?,'new',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      ).bind(zoneId, c.kind, c.key, c.title, c.severity, c.first, c.last, c.events, c.mitigated, c.not_mitigated, c.exposed,
        c.ips.length, JSON.stringify(c.ips), JSON.stringify(c.hosts), c.techniques.join(","), c.asn, c.asn_desc, c.country, c.tool, now, now));
      stmts.push(db.prepare(
        `INSERT INTO incident_activity (incident_id, at, actor, type, text)
         VALUES ((SELECT MAX(id) FROM incidents WHERE zone_id = ? AND kind = ? AND corr_key = ?), ?, 'sistema', 'created', ?)`,
      ).bind(zoneId, c.kind, c.key, now, tr("Incidente criado pela correlação {0}.", [c.kind === "ip" ? "por IP" : "por ASN + ferramenta"])));
      created++;
    }
  }
  stmts.push(db.prepare(
    `INSERT INTO sync_state (zone_id, kind, last_ts, last_run, last_error) VALUES (?, 'correlate', ?, ?, NULL)
     ON CONFLICT(zone_id, kind) DO UPDATE SET last_ts = excluded.last_ts, last_run = excluded.last_run, last_error = NULL`,
  ).bind(zoneId, to, now));
  for (let i = 0; i < stmts.length; i += 250) await db.batch(stmts.slice(i, i + 250));
  if (m && (created || updated)) m.notes.push(tr("Correlação: {0} incidente(s) novo(s), {1} atualizado(s).", [created, updated]));
  return { created, updated };
}

export async function correlateAll(env: Env, m?: Meter) {
  // Garante que eventos ainda não classificados pelo motor de hunting entrem com as marcações certas.
  await backfillHunting(env, 2000).catch(() => 0);
  const zones = (await env.DB.prepare("SELECT id, name FROM zones WHERE status IS NOT 'imported'").all<{ id: string; name: string }>()).results;
  const out: Record<string, unknown> = {};
  for (const z of zones) {
    if (m && m.left() < 5) { out[z.name] = "adiado"; continue; }
    try { out[z.name] = await correlateZone(env, z.id, m); }
    catch (e) { out[z.name] = tr("erro: {0}", [(e as Error).message]); }
  }
  return out;
}

// ===================================================================== Sankey

interface FlowRow { path: string[]; n: number }

/** Monta nós/links de um Sankey em camadas, mantendo os N maiores de cada camada e agrupando o resto em "Outros". */
export function buildSankey(rows: FlowRow[], layerNames: string[], topN: number[]) {
  const layers = layerNames.length;
  const keep: Set<string>[] = [];
  for (let l = 0; l < layers; l++) {
    const tot = new Map<string, number>();
    for (const r of rows) tot.set(r.path[l], (tot.get(r.path[l]) || 0) + r.n);
    keep.push(new Set([...tot.entries()].sort((a, b) => b[1] - a[1]).slice(0, topN[l] ?? 10).map(([k]) => k)));
  }
  const nodeIdx = new Map<string, number>();
  const nodes: { name: string; value: number; tooltipData?: Record<string, string> }[] = [];
  const linkMap = new Map<string, number>();
  const node = (l: number, label: string) => {
    const shown = keep[l].has(label) ? label : `Outros (${layerNames[l].toLowerCase()})`;
    const id = `${l}\u0000${shown}`;
    if (!nodeIdx.has(id)) {
      // nomes precisam ser únicos no ECharts: o mesmo rótulo em camadas diferentes ganha espaços invisíveis
      nodeIdx.set(id, nodes.length);
      nodes.push({ name: shown + "​".repeat(l), value: 0, tooltipData: { Camada: layerNames[l] } });
    }
    return nodeIdx.get(id)!;
  };
  for (const r of rows) {
    const idx = r.path.map((p, l) => node(l, p || "—"));
    idx.forEach((i, l) => { if (l === 0) nodes[i].value += r.n; });
    for (let l = 0; l < layers - 1; l++) {
      const k = `${idx[l]}>${idx[l + 1]}`;
      linkMap.set(k, (linkMap.get(k) || 0) + r.n);
    }
  }
  // valor de cada nó = soma do que entra (ou sai, na primeira camada)
  const inflow = new Map<number, number>();
  for (const [k, v] of linkMap) { const t = Number(k.split(">")[1]); inflow.set(t, (inflow.get(t) || 0) + v); }
  for (const [t, v] of inflow) nodes[t].value = v;
  const links = [...linkMap.entries()].map(([k, value]) => {
    const [source, target] = k.split(">").map(Number);
    return { source, target, value };
  });
  return { nodes, links, layers: layerNames };
}

const OUTCOME = `CASE WHEN ${MIT} THEN 'Mitigado' WHEN ${ORIGIN_OK} THEN 'Passou (origem 2xx)' ELSE 'Passou / só registrado' END`;

export async function sankeyReport(env: Env, zoneId: string, kind: string, hours: number) {
  await guardReport(env, env.DB, [zoneId], hours, 1);
  const since = new Date(Date.now() - hours * 3600_000).toISOString();
  const db = env.DB;
  if (kind === "technique") {
    const rows = (await db.prepare(
      `SELECT e.mitre, e.host, ${OUTCOME} AS outcome, COUNT(*) AS n FROM security_events e
       WHERE e.zone_id = ? AND e.datetime >= ? AND e.mitre IS NOT NULL GROUP BY 1, 2, 3`,
    ).bind(zoneId, since).all<{ mitre: string; host: string; outcome: string; n: number }>()).results;
    const flows: FlowRow[] = [];
    for (const r of rows) for (const t of r.mitre.split(",")) {
      flows.push({ path: [`${t} ${TECHNIQUES[t]?.name ?? ""}`.trim(), r.host || "—", r.outcome], n: r.n });
    }
    return buildSankey(flows, [tr("Técnica"), "Host", "Desfecho"], [8, 10, 3]);
  }
  if (kind === "product") {
    const rows = (await db.prepare(
      `SELECT COALESCE(e.source,'?') AS source, COALESCE(e.action,'?') AS action,
         CASE WHEN e.origin_status IS NULL OR e.origin_status = 0 THEN 'Não chegou à origem'
              ELSE 'Origem ' || (e.origin_status / 100) || 'xx' END AS origin, COUNT(*) AS n
       FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? GROUP BY 1, 2, 3`,
    ).bind(zoneId, since).all<{ source: string; action: string; origin: string; n: number }>()).results;
    return buildSankey(rows.map((r) => ({ path: [r.source, r.action, r.origin], n: r.n })), [tr("Produto"), tr("Ação"), tr("Origem")], [8, 8, 6]);
  }
  // origin (padrão): país → ASN → host → desfecho
  const rows = (await db.prepare(
    `SELECT COALESCE(e.country,'?') AS country, COALESCE(e.client_asn,'?') AS asn, MAX(e.client_asn_desc) AS asn_desc,
       COALESCE(e.host,'?') AS host, ${OUTCOME} AS outcome, COUNT(*) AS n
     FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? GROUP BY 1, 2, 4, 5`,
  ).bind(zoneId, since).all<{ country: string; asn: string; asn_desc: string | null; host: string; outcome: string; n: number }>()).results;
  return buildSankey(
    rows.map((r) => ({ path: [r.country, `AS${r.asn}${r.asn_desc ? " " + r.asn_desc.slice(0, 24) : ""}`, r.host, r.outcome], n: r.n })),
    [tr("País"), "ASN", "Host", "Desfecho"], [8, 10, 10, 3],
  );
}

// ===================================================================== API dos incidentes

export async function listIncidents(env: Env, p: URLSearchParams) {
  const where: string[] = ["1 = 1"];
  const args: unknown[] = [];
  const zone = p.get("zone");
  if (zone) { where.push("i.zone_id = ?"); args.push(zone); }
  const status = p.get("status");
  if (status === "open") where.push("i.status <> 'resolved'");
  else if (status) { where.push("i.status = ?"); args.push(status); }
  const sev = p.get("severity");
  if (sev) { where.push("i.severity = ?"); args.push(sev); }
  const kind = p.get("kind");
  if (kind) { where.push("i.kind = ?"); args.push(kind); }
  const days = Math.min(Math.max(Number(p.get("days") || 30), 1), 365);
  where.push("i.last_seen >= ?"); args.push(new Date(Date.now() - days * 86400_000).toISOString());
  const rows = (await env.DB.prepare(
    `SELECT i.*, z.name AS zone_name, (SELECT COUNT(*) FROM playbook_progress p WHERE p.incident_id = i.id) AS pb_done
       FROM incidents i JOIN zones z ON z.id = i.zone_id
     WHERE ${where.join(" AND ")}
     ORDER BY CASE i.status WHEN 'resolved' THEN 1 ELSE 0 END,
       CASE i.severity WHEN 'Crítica' THEN 4 WHEN 'Alta' THEN 3 WHEN 'Média' THEN 2 ELSE 1 END DESC, i.last_seen DESC
     LIMIT 300`,
  ).bind(...args).all<any>()).results;
  return rows.map((r) => ({ ...r, ips: parseList(r.ips_json), hosts: parseList(r.hosts_json) }));
}

export async function incidentDetail(env: Env, id: number) {
  const db = env.DB;
  const inc = await db.prepare("SELECT i.*, z.name AS zone_name FROM incidents i JOIN zones z ON z.id = i.zone_id WHERE i.id = ?")
    .bind(id).first<any>();
  if (!inc) return null;
  const ips = parseList(inc.ips_json);
  const hosts = parseList(inc.hosts_json);
  // Custo: as consultas abaixo leem só os eventos deste incidente (índice client_ip, datetime).
  await guardReport(env, db, [inc.zone_id], 1, 0); // só verifica se relatórios estão liberados
  const ph = ips.map(() => "?").join(",") || "''";
  const W = `e.zone_id = ? AND e.client_ip IN (${ph}) AND e.datetime >= ? AND e.datetime <= ?`;
  const A = [inc.zone_id, ...ips, inc.first_seen, inc.last_seen];
  const spanH = (Date.parse(inc.last_seen) - Date.parse(inc.first_seen)) / 3600_000;
  const bucketLen = spanH > 12 ? 13 : 15; // hora ou 10 minutos

  const [alerts, timeline, flow, assets, paths, evIps, evUris, evUas, verdicts, activity, similar] = await db.batch([
    db.prepare(`SELECT e.rule_id, COALESCE(MAX(r.description), NULLIF(MAX(e.description),''), e.rule_id) AS title,
                  MAX(e.source) AS source, GROUP_CONCAT(DISTINCT e.action) AS actions, GROUP_CONCAT(DISTINCT e.mitre) AS mitre,
                  COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, COUNT(DISTINCT e.host) AS hosts,
                  TOTAL(${MIT}) AS mitigated, TOTAL(${F(SUSP_FLAGS)}) AS suspicious, TOTAL(${F(SUSP_FLAGS)} AND ${ORIGIN_OK}) AS exposed,
                  MIN(e.datetime) AS first, MAX(e.datetime) AS last
                FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                WHERE ${W} GROUP BY e.rule_id ORDER BY first`).bind(...A),
    db.prepare(`SELECT substr(e.datetime, 1, ${bucketLen}) AS bucket, e.action, COUNT(*) AS n FROM security_events e
                WHERE ${W} GROUP BY 1, 2 ORDER BY 1`).bind(...A),
    db.prepare(`SELECT e.client_ip, e.host, COALESCE(MAX(r.description), NULLIF(MAX(e.description),''), e.rule_id, '?') AS rule,
                  CASE WHEN ${MIT} THEN 'Mitigado' WHEN ${ORIGIN_OK} THEN 'Passou (origem 2xx)' ELSE 'Passou / só registrado' END AS outcome,
                  COUNT(*) AS n
                FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                WHERE ${W} GROUP BY 1, 2, e.rule_id, 4`).bind(...A),
    db.prepare(`SELECT e.host AS key, COUNT(*) AS n, TOTAL(${MIT}) AS mitigated, TOTAL(${ORIGIN_OK}) AS origin_2xx,
                  COUNT(DISTINCT e.path) AS paths FROM security_events e WHERE ${W} GROUP BY 1 ORDER BY n DESC`).bind(...A),
    db.prepare(`SELECT e.host, e.path, COUNT(*) AS n, TOTAL(${MIT}) AS mitigated, TOTAL(${ORIGIN_OK}) AS origin_2xx,
                  MAX(e.hunt_match) AS matched FROM security_events e WHERE ${W} GROUP BY 1, 2 ORDER BY n DESC LIMIT 30`).bind(...A),
    db.prepare(`SELECT e.client_ip AS value, COUNT(*) AS n, MAX(e.country) AS country, MAX(e.client_asn) AS asn,
                  TOTAL(${MIT}) AS mitigated, TOTAL(${F(SUSP_FLAGS)}) AS suspicious, MIN(e.datetime) AS first, MAX(e.datetime) AS last
                FROM security_events e WHERE ${W} GROUP BY 1 ORDER BY n DESC`).bind(...A),
    db.prepare(`SELECT COALESCE(e.host,'') || COALESCE(e.path,'') || COALESCE(e.query,'') AS value, COUNT(*) AS n,
                  MAX(e.hunt_match) AS matched, TOTAL(${MIT}) AS mitigated, TOTAL(${ORIGIN_OK}) AS origin_2xx
                FROM security_events e WHERE ${W} AND ${F(SUSP_FLAGS)} GROUP BY 1 ORDER BY origin_2xx DESC, n DESC LIMIT 30`).bind(...A),
    db.prepare(`SELECT e.user_agent AS value, COUNT(*) AS n, COUNT(DISTINCT e.client_ip) AS ips FROM security_events e
                WHERE ${W} GROUP BY 1 ORDER BY n DESC LIMIT 10`).bind(...A),
    db.prepare("SELECT * FROM evidence_verdicts WHERE incident_id = ?").bind(id),
    db.prepare("SELECT * FROM incident_activity WHERE incident_id = ? ORDER BY at DESC, id DESC LIMIT 200").bind(id),
    db.prepare(`SELECT i.id, i.title, i.severity, i.status, i.kind, i.last_seen, i.events, i.ip_count, i.techniques,
                  CASE WHEN i.asn IS NOT NULL AND i.asn = ? THEN 'Mesmo ASN'
                       WHEN i.tool IS NOT NULL AND i.tool = ? THEN 'Mesma ferramenta'
                       ELSE 'Mesma técnica' END AS reason
                FROM incidents i
                WHERE i.zone_id = ? AND i.id <> ? AND i.last_seen >= ?
                  AND ((i.asn IS NOT NULL AND i.asn = ?) OR (i.tool IS NOT NULL AND i.tool = ?)
                       OR (? <> '' AND i.techniques LIKE '%' || ? || '%'))
                ORDER BY i.last_seen DESC LIMIT 10`).bind(
      inc.asn, inc.tool, inc.zone_id, id, new Date(Date.now() - 30 * 86400_000).toISOString(),
      inc.asn, inc.tool, String(inc.techniques || "").split(",")[0] || "", String(inc.techniques || "").split(",")[0] || ""),
  ]);

  const flowRows = (flow.results as any[]).map((r) => ({ path: [r.client_ip, r.host || "—", r.rule, r.outcome], n: r.n }));
  const ipList = ips.slice(0, 50);
  const blockRule = inc.kind === "campaign" && inc.asn
    ? `(ip.src.asnum eq ${inc.asn}${inc.tool ? ` and lower(http.user_agent) contains "${String(inc.tool).replace(/"/g, "")}"` : ""}${hosts.length ? ` and http.host in {${hosts.slice(0, 10).map((h: string) => `"${h}"`).join(" ")}}` : ""})`
    : `(ip.src in {${ipList.join(" ")}})`;
  return {
    incident: { ...inc, ips, hosts, techniques: String(inc.techniques || "").split(",").filter(Boolean) },
    bucket: bucketLen === 13 ? "hour" : "10min",
    alerts: alerts.results, timeline: timeline.results,
    graph: buildSankey(flowRows, ["IP", "Host", tr("Regra"), tr("Desfecho")], [12, 10, 10, 3]),
    assets: assets.results, paths: paths.results,
    evidence: { ips: evIps.results, uris: evUris.results, uas: evUas.results },
    verdicts: verdicts.results, activity: activity.results, similar: similar.results,
    response: {
      blockRule,
      note: tr("O token do painel é somente leitura. Copie a expressão para uma custom rule (ação Block ou Managed Challenge) no painel da Cloudflare ou peça aos administradores."),
    },
    techniquesInfo: String(inc.techniques || "").split(",").filter(Boolean).map((t: string) => TECHNIQUES[t]).filter(Boolean),
  };
}

const STATUS = ["new", "active", "resolved"];
const CLASS = ["true_positive", "false_positive", "informational", ""];
const VERDICT = ["malicious", "suspicious", "clean", ""];
export const STATUS_PT: Record<string, string> = { new: tr("Novo"), active: tr("Em andamento"), resolved: tr("Resolvido") };
export const CLASS_PT: Record<string, string> = { true_positive: tr("Verdadeiro positivo"), false_positive: tr("Falso positivo"), informational: tr("Informativo"), "": tr("sem classificação") };

/** Texto-base (PII mascarado pelo chamador) usado para pedir o resumo por IA de um incidente. */
export function incidentAiPrompt(d: Awaited<ReturnType<typeof incidentDetail>>): string {
  if (!d) return "";
  const i: any = d.incident;
  return [
    `Incidente ${i.severity}: ${i.title}`,
    `Zona: ${i.zone_name} | Status: ${STATUS_PT[i.status] || i.status} | Classificação: ${i.classification ? CLASS_PT[i.classification] || i.classification : "—"}`,
    `Janela: ${i.first_seen} a ${i.last_seen}`,
    `Eventos: ${i.events}, mitigados ${i.mitigated}, expostos(2xx) ${i.exposed}`,
    `Técnicas: ${i.techniques.join(", ") || "—"}`,
    `Hosts: ${i.hosts.slice(0, 8).join(", ") || "—"}`,
    `IPs: ${i.ips.slice(0, 8).join(", ") || "—"}`,
    `URIs: ${(d.evidence.uris as any[]).slice(0, 8).map((u) => String(u.value).split("?")[0]).join(" | ") || "—"}`,
    `User-agents: ${(d.evidence.uas as any[]).slice(0, 4).map((u) => u.value).join(" | ") || "—"}`,
  ].join("\n");
}

/** Calcula as gravações de uma alteração de incidente, sem gravar. Base do PATCH único e do lote. */
function planIncidentUpdate(db: D1Database, inc: any, actor: string, body: any, now: string):
  { error: string } | { stmts: D1PreparedStatement[]; resolving: boolean } {
  const id = inc.id;
  const sets: string[] = [];
  const args: unknown[] = [];
  const acts: D1PreparedStatement[] = [];
  const act = (type: string, text: string) => acts.push(db.prepare(
    "INSERT INTO incident_activity (incident_id, at, actor, type, text) VALUES (?,?,?,?,?)").bind(id, now, actor, type, text.slice(0, 2000)));

  if (body.status !== undefined && body.status !== inc.status) {
    if (!STATUS.includes(body.status)) return { error: tr("status inválido") };
    sets.push("status = ?"); args.push(body.status);
    act("status", tr("Status: {0} → {1}", [STATUS_PT[inc.status], STATUS_PT[body.status]]));
  }
  if (body.classification !== undefined && (body.classification || null) !== inc.classification) {
    if (!CLASS.includes(body.classification)) return { error: tr("classificação inválida") };
    sets.push("classification = ?"); args.push(body.classification || null);
    act("classification", tr("Classificação: {0}", [CLASS_PT[body.classification || ""]]));
  }
  if (body.assigned_to !== undefined && (body.assigned_to || null) !== inc.assigned_to) {
    const who = String(body.assigned_to || "").trim().slice(0, 120);
    sets.push("assigned_to = ?"); args.push(who || null);
    act("assign", who ? tr("Atribuído a {0}", [who]) : tr("Atribuição removida"));
  }
  if (body.comment) act("comment", String(body.comment));
  const stmts: D1PreparedStatement[] = [];
  if (sets.length) stmts.push(db.prepare(`UPDATE incidents SET ${sets.join(", ")}, updated_at = ? WHERE id = ?`).bind(...args, now, id));
  stmts.push(...acts);
  return { stmts, resolving: body.status === "resolved" && inc.status !== "resolved" };
}

/** Ao resolver, preserva as evidências no R2 (melhor esforço). Custa ~6 subrequests por incidente. */
async function preserveOnResolve(env: Env, id: number, actor: string) {
  if (!env.REPORTS) return;
  const { snapshotEvidence } = await import("./respond");
  await snapshotEvidence(env, id, actor, "resolução").catch((e) => console.error("evidências:", (e as Error).message));
}

export async function updateIncident(env: Env, id: number, actor: string, body: any) {
  const db = env.DB;
  const inc = await db.prepare("SELECT * FROM incidents WHERE id = ?").bind(id).first<any>();
  if (!inc) return json({ error: tr("incidente não encontrado") }, 404);
  const plan = planIncidentUpdate(db, inc, actor, body, nowIso());
  if ("error" in plan) return json({ error: plan.error }, 400);
  if (!plan.stmts.length) return json({ ok: true, changed: false });
  await db.batch(plan.stmts);
  if (plan.resolving) await preserveOnResolve(env, id, actor);
  return json({ ok: true, changed: true });
}

// O plano Free permite 50 subrequests por requisição, e cada chamada ao D1 ou ao R2 conta.
// O lote lê todos os incidentes numa consulta e grava tudo num só batch: 2 subrequests até INCIDENT_BULK_MAX.
// A preservação de evidências não cabe nesse orçamento para todos: o lote preserva só as primeiras.
const BULK_EVIDENCE_MAX = 4;

/** Altera status/classificação de vários incidentes. canSee filtra as zonas do usuário. */
export async function updateIncidentsBulk(env: Env, ids: number[], actor: string, body: any, canSee: (zoneId: string) => boolean) {
  const db = env.DB;
  const rows = (await db.prepare(`SELECT * FROM incidents WHERE id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all<any>()).results;
  const byId = new Map(rows.map((r) => [r.id as number, r]));
  const now = nowIso();
  const denied: number[] = [];
  const stmts: D1PreparedStatement[] = [];
  const resolved: number[] = [];
  let changed = 0;
  for (const id of ids) {
    const inc = byId.get(id);
    if (!inc || !canSee(inc.zone_id)) { denied.push(id); continue; }
    const plan = planIncidentUpdate(db, inc, actor, body, now);
    if ("error" in plan) return { error: plan.error };
    if (!plan.stmts.length) continue;
    stmts.push(...plan.stmts); changed++;
    if (plan.resolving) resolved.push(id);
  }
  if (stmts.length) await db.batch(stmts);
  const preserve = env.REPORTS ? resolved.slice(0, BULK_EVIDENCE_MAX) : [];
  for (const id of preserve) await preserveOnResolve(env, id, actor);
  return { ok: true, changed, denied, total: ids.length, evidencePending: env.REPORTS ? resolved.length - preserve.length : 0 };
}

export async function setVerdict(env: Env, id: number, actor: string, body: any) {
  const type = String(body.entity_type || "");
  const value = String(body.value || "").slice(0, 2000);
  const verdict = String(body.verdict ?? "");
  if (!["ip", "uri", "ua"].includes(type) || !value || !VERDICT.includes(verdict)) return json({ error: tr("veredito inválido") }, 400);
  const db = env.DB;
  const now = nowIso();
  const label: Record<string, string> = { malicious: "Malicioso", suspicious: "Suspeito", clean: "Limpo", "": tr("sem veredito") };
  await db.batch([
    verdict
      ? db.prepare(`INSERT INTO evidence_verdicts (incident_id, entity_type, value, verdict, set_by, at) VALUES (?,?,?,?,?,?)
                    ON CONFLICT(incident_id, entity_type, value) DO UPDATE SET verdict = excluded.verdict, set_by = excluded.set_by, at = excluded.at`)
          .bind(id, type, value, verdict, actor, now)
      : db.prepare("DELETE FROM evidence_verdicts WHERE incident_id = ? AND entity_type = ? AND value = ?").bind(id, type, value),
    db.prepare("INSERT INTO incident_activity (incident_id, at, actor, type, text) VALUES (?,?,?,?,?)")
      .bind(id, now, actor, "verdict", tr("Veredito de {0} {1}: {2}", [type.toUpperCase(), value.slice(0, 120), label[verdict]])),
  ]);
  return json({ ok: true });
}
