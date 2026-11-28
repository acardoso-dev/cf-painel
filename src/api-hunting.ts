// Rotas analíticas inspiradas no workbook "WB Cloudflare WAF - Hunting & Security" e no
// documento "Hunting - Cloudflare_CL": ações/regras, hunting MITRE, investigação de IP,
// tráfego/origem (GraphQL ao vivo) e saúde da ingestão.

import type { Env } from "./env";
import { graphql } from "./cf";
import { getBudget } from "./usage";
import {
  BLOCK_ACTIONS, CHALLENGE_FAILED, CHALLENGE_ISSUED, CHALLENGE_SOLVED, FLAG, MITIGATION_ACTIONS, PASS_ACTIONS,
  TECHNIQUES, sqlList, uaTool,
} from "./hunting";

const MIT = `e.action IN (${sqlList(MITIGATION_ACTIONS)})`;
const BLK = `e.action IN (${sqlList(BLOCK_ACTIONS)})`;
const CHI = `e.action IN (${sqlList(CHALLENGE_ISSUED)})`;
const CHS = `e.action IN (${sqlList(CHALLENGE_SOLVED)})`;
const CHF = `e.action IN (${sqlList(CHALLENGE_FAILED)})`;
const PASS = `e.action IN (${sqlList(PASS_ACTIONS)})`;
const SUSP = `(COALESCE(e.hunt_flags,0) & ${FLAG.TRAVERSAL | FLAG.SENSITIVE | FLAG.PAYLOAD | FLAG.SCANNER_UA}) > 0`;
const ORIGIN_OK = "(e.origin_status BETWEEN 200 AND 299)";

export const clampInt = (v: string | null, def: number, min: number, max: number) => {
  const n = Number(v);
  return Number.isFinite(n) && v !== null && v !== "" ? Math.min(Math.max(Math.floor(n), min), max) : def;
};

const since = (hours: number) => new Date(Date.now() - hours * 3600_000).toISOString();

function allowlist(env: Env): string[] {
  return (env.HUNT_ALLOWLIST ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

/** WHERE base: zona + período + (opcional) exclusão da allowlist de IPs conhecidos. */
function base(env: Env, zoneId: string, hours: number, excludeAllow = true) {
  const where = ["e.zone_id = ?", "e.datetime >= ?"];
  const args: unknown[] = [zoneId, since(hours)];
  const allow = excludeAllow ? allowlist(env) : [];
  if (allow.length) {
    where.push(`COALESCE(e.client_ip,'') NOT IN (${allow.map(() => "?").join(",")})`);
    args.push(...allow);
  }
  return { sql: where.join(" AND "), args };
}

const rows = async <T = Record<string, unknown>>(s: D1PreparedStatement) => (await s.all<T>()).results;

// ===================================================================== Ações e regras

export async function actionsReport(env: Env, zoneId: string, hours: number) {
  const db = env.DB;
  const b = base(env, zoneId, hours, false);
  const [matrix, topRules, passExceptions, logRules, challenge] = await db.batch([
    db.prepare(`SELECT COALESCE(e.source,'?') AS source, COUNT(*) AS total,
                  SUM(${BLK}) AS block, SUM(${CHI}) AS challenge, SUM(e.action = 'log') AS log,
                  SUM(${PASS}) AS pass, SUM(e.action LIKE 'link_maze%') AS labyrinth,
                  COUNT(*) - SUM(${BLK}) - SUM(${CHI}) - SUM(e.action = 'log') - SUM(${PASS}) - SUM(e.action LIKE 'link_maze%') AS other
                FROM security_events e WHERE ${b.sql} GROUP BY 1 ORDER BY total DESC`).bind(...b.args),
    db.prepare(`SELECT e.rule_id, COALESCE(MAX(r.description), NULLIF(MAX(e.description),'')) AS description,
                  MAX(e.source) AS source, GROUP_CONCAT(DISTINCT e.action) AS actions, COUNT(*) AS events,
                  COUNT(DISTINCT e.client_ip) AS ips, COUNT(DISTINCT e.host) AS hosts,
                  SUM(${SUSP}) AS suspicious, MIN(e.datetime) AS first, MAX(e.datetime) AS last
                FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                WHERE ${b.sql} AND e.rule_id <> '' GROUP BY e.rule_id ORDER BY events DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT e.rule_id, COALESCE(MAX(r.description), NULLIF(MAX(e.description),'')) AS description,
                  MAX(e.source) AS source, GROUP_CONCAT(DISTINCT e.action) AS actions, COUNT(*) AS events,
                  SUM(${SUSP}) AS suspicious, COUNT(DISTINCT CASE WHEN ${SUSP} THEN e.client_ip END) AS suspicious_ips,
                  COUNT(DISTINCT e.client_ip) AS ips, SUM(${ORIGIN_OK}) AS origin_2xx
                FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                WHERE ${b.sql} AND ${PASS} GROUP BY e.rule_id ORDER BY suspicious DESC, events DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT e.rule_id, COALESCE(MAX(r.description), NULLIF(MAX(e.description),'')) AS description,
                  MAX(e.source) AS source, COUNT(*) AS events, SUM(${SUSP}) AS suspicious,
                  COUNT(DISTINCT e.client_ip) AS ips, COUNT(DISTINCT e.host) AS hosts, SUM(${ORIGIN_OK}) AS origin_2xx
                FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                WHERE ${b.sql} AND e.action = 'log' GROUP BY e.rule_id ORDER BY suspicious DESC, events DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT COALESCE(e.host,'?') AS host, SUM(${CHI}) AS issued, SUM(${CHS}) AS solved, SUM(${CHF}) AS failed,
                  COUNT(DISTINCT CASE WHEN ${CHI} THEN e.client_ip END) AS ips
                FROM security_events e WHERE ${b.sql}
                GROUP BY 1 HAVING issued > 0 OR solved > 0 ORDER BY issued DESC LIMIT 50`).bind(...b.args),
  ]);
  return {
    matrix: matrix.results, topRules: topRules.results, passExceptions: passExceptions.results,
    logRules: logRules.results, challenge: challenge.results,
  };
}

// ===================================================================== Hunting (MITRE)

type Sev = "Crítica" | "Alta" | "Média" | "Baixa";

export async function huntingReport(env: Env, zoneId: string, p: URLSearchParams) {
  const db = env.DB;
  const hours = clampInt(p.get("hours"), 24, 1, 24 * 365);
  const burst = clampInt(p.get("burst"), 100, 5, 100000);
  const windowMin = clampInt(p.get("window"), 5, 1, 60);
  const loginMin = clampInt(p.get("login"), 10, 2, 100000);
  const b = base(env, zoneId, hours);

  const F = (f: number) => `(COALESCE(e.hunt_flags,0) & ${f}) > 0`;
  const techSql = (cond: string) => db.prepare(
    `SELECT COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT}) AS mitigated,
            SUM(NOT ${MIT}) AS not_mitigated, SUM(${ORIGIN_OK}) AS origin_2xx
     FROM security_events e WHERE ${b.sql} AND ${cond}`).bind(...b.args);

  const binExpr = `CAST(strftime('%s', e.datetime) AS INTEGER) / ${windowMin * 60}`;

  const [t1190, t15953, t15952, triage, probes, uaRows, brute, bursts, samples, pending] = await db.batch([
    techSql(F(FLAG.PAYLOAD | FLAG.TRAVERSAL)),
    techSql(F(FLAG.SENSITIVE)),
    techSql(F(FLAG.SCANNER_UA)),
    db.prepare(`SELECT e.client_ip AS ip, MAX(e.country) AS country, MAX(e.client_asn) AS asn, MAX(e.client_asn_desc) AS asn_desc,
                  COUNT(*) AS events, SUM(${MIT}) AS mitigated, SUM(NOT ${MIT}) AS not_mitigated,
                  SUM(${F(FLAG.PAYLOAD | FLAG.TRAVERSAL)}) AS payload, SUM(${F(FLAG.SENSITIVE)}) AS sensitive,
                  SUM(${F(FLAG.SCANNER_UA)}) AS scanner, SUM(${F(FLAG.LOGIN)}) AS login,
                  SUM(${F(FLAG.SENSITIVE | FLAG.PAYLOAD | FLAG.TRAVERSAL)} AND ${ORIGIN_OK}) AS exposed,
                  COUNT(DISTINCT e.host) AS hosts, GROUP_CONCAT(DISTINCT e.host) AS host_list,
                  GROUP_CONCAT(DISTINCT e.mitre) AS mitre, MIN(e.datetime) AS first, MAX(e.datetime) AS last
                FROM security_events e WHERE ${b.sql} AND e.client_ip IS NOT NULL
                GROUP BY e.client_ip
                HAVING payload > 0 OR sensitive > 0 OR scanner > 0 OR mitigated > 0
                ORDER BY events DESC LIMIT 500`).bind(...b.args),
    db.prepare(`SELECT e.host, e.path, COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT}) AS mitigated,
                  SUM(${ORIGIN_OK}) AS origin_2xx, MAX(e.hunt_match) AS matched, MAX(e.datetime) AS last
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.SENSITIVE | FLAG.TRAVERSAL)}
                GROUP BY e.host, e.path ORDER BY origin_2xx DESC, events DESC LIMIT 100`).bind(...b.args),
    db.prepare(`SELECT e.user_agent AS ua, COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT}) AS mitigated,
                  SUM(${ORIGIN_OK}) AS origin_2xx
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.SCANNER_UA | FLAG.GENERIC_UA)}
                GROUP BY e.user_agent ORDER BY events DESC LIMIT 1000`).bind(...b.args),
    db.prepare(`SELECT ip, SUM(n) AS attempts, MAX(n) AS peak, COUNT(*) AS windows, MAX(paths) AS paths,
                  SUM(mitigated) AS mitigated, MAX(hosts) AS hosts, MAX(last) AS last
                FROM (SELECT e.client_ip AS ip, ${binExpr} AS bin, COUNT(*) AS n, COUNT(DISTINCT e.path) AS paths,
                        SUM(${MIT}) AS mitigated, GROUP_CONCAT(DISTINCT e.host) AS hosts, MAX(e.datetime) AS last
                      FROM security_events e WHERE ${b.sql} AND ${F(FLAG.LOGIN)} AND e.client_ip IS NOT NULL
                      GROUP BY 1, 2)
                GROUP BY ip HAVING attempts >= ? ORDER BY attempts DESC LIMIT 50`).bind(...b.args, loginMin),
    db.prepare(`SELECT e.client_ip AS ip, ${binExpr} AS bin, COUNT(*) AS n, COUNT(DISTINCT e.path) AS paths,
                  SUM(${MIT}) AS mitigated, GROUP_CONCAT(DISTINCT e.host) AS hosts, MAX(e.country) AS country
                FROM security_events e WHERE ${b.sql} AND e.client_ip IS NOT NULL
                GROUP BY 1, 2 HAVING n >= ? ORDER BY n DESC LIMIT 50`).bind(...b.args, burst),
    db.prepare(`SELECT e.datetime, e.client_ip, e.country, e.host, e.method, e.path, e.query, e.user_agent, e.action,
                  e.source, e.rule_id, e.hunt_match, e.edge_status, e.origin_status, e.ray_name
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.PAYLOAD | FLAG.TRAVERSAL)}
                ORDER BY (NOT ${MIT}) DESC, e.datetime DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT COUNT(*) AS n FROM security_events WHERE zone_id = ? AND hunt_flags IS NULL`).bind(zoneId),
  ]);

  // Triagem por IP com a mesma lógica de severidade do documento de hunting.
  const sevOrder: Record<Sev, number> = { "Crítica": 1, "Alta": 2, "Média": 3, "Baixa": 4 };
  const triageRows = (triage.results as any[]).map((r) => {
    let severity: Sev = "Baixa";
    let reason = "Somente eventos mitigados";
    if (r.not_mitigated > 0 && r.payload > 0) { severity = "Crítica"; reason = "Payload de exploração não mitigado"; }
    else if (r.exposed > 0) { severity = "Crítica"; reason = "Arquivo sensível/payload respondido com 2xx pela origem"; }
    else if (r.not_mitigated > 0 && r.sensitive > 0) { severity = "Alta"; reason = "Sondagem de arquivos sensíveis não mitigada"; }
    else if (r.scanner > 0) { severity = "Média"; reason = "Ferramenta de varredura identificada"; }
    else if (r.sensitive > 0 || r.payload > 0) { severity = "Média"; reason = "Sondagem/payload, porém mitigado"; }
    return {
      ...r, severity, reason, priority: sevOrder[severity],
      mitre: [...new Set(String(r.mitre || "").split(",").filter(Boolean))],
      host_list: String(r.host_list || "").split(",").filter(Boolean).slice(0, 10),
    };
  }).sort((a, b2) => a.priority - b2.priority || b2.events - a.events).slice(0, 200);

  // Agrupa user-agents por ferramenta.
  const tools = new Map<string, { tool: string; events: number; ips: number; mitigated: number; origin_2xx: number; examples: string[] }>();
  for (const r of uaRows.results as any[]) {
    const tool = uaTool(r.ua) || "outro";
    const t = tools.get(tool) || { tool, events: 0, ips: 0, mitigated: 0, origin_2xx: 0, examples: [] };
    t.events += r.events; t.ips += r.ips; t.mitigated += r.mitigated; t.origin_2xx += r.origin_2xx;
    if (t.examples.length < 3 && r.ua) t.examples.push(r.ua);
    tools.set(tool, t);
  }

  const bruteRows = (brute.results as any[]).map((r) => ({ ...r, hosts: String(r.hosts || "").split(",").filter(Boolean) }));
  const burstRows = (bursts.results as any[]).map((r) => ({
    ...r, start: new Date(r.bin * windowMin * 60_000).toISOString(), hosts: String(r.hosts || "").split(",").filter(Boolean),
  }));

  const tech = (id: string, d: any, extra = {}) => ({ ...TECHNIQUES[id], ...d, ...extra });
  return {
    params: { hours, burst, windowMin, loginMin, allowlist: allowlist(env).length },
    pendingClassification: (pending.results[0] as any)?.n ?? 0,
    techniques: [
      tech("T1190", t1190.results[0]),
      tech("T1595.003", t15953.results[0]),
      tech("T1595.002", t15952.results[0]),
      tech("T1110", {
        events: bruteRows.reduce((s, r) => s + r.attempts, 0), ips: bruteRows.length,
        mitigated: bruteRows.reduce((s, r) => s + r.mitigated, 0),
        not_mitigated: bruteRows.reduce((s, r) => s + r.attempts - r.mitigated, 0), origin_2xx: null,
      }),
      tech("T1499", {
        events: burstRows.reduce((s, r) => s + r.n, 0), ips: new Set(burstRows.map((r) => r.ip)).size,
        mitigated: burstRows.reduce((s, r) => s + r.mitigated, 0),
        not_mitigated: burstRows.reduce((s, r) => s + r.n - r.mitigated, 0), origin_2xx: null,
      }),
    ],
    triage: triageRows,
    probes: probes.results,
    scanners: [...tools.values()].sort((a, b2) => b2.events - a.events),
    bruteForce: bruteRows,
    bursts: burstRows,
    payloadSamples: samples.results,
  };
}

// ===================================================================== Investigação de IP

const IP_RE = /^[0-9a-fA-F:.]{3,45}$/;

export async function ipReport(env: Env, ip: string, hours: number, allowed: string[] | null = null) {
  if (!IP_RE.test(ip)) throw new Error("IP inválido");
  const db = env.DB;
  // Só as zonas liberadas ao usuário (IDs vêm do banco: 32 hex, sem entrada do usuário).
  const zoneSet = allowed === null ? "(SELECT id FROM zones)" : `(${sqlList(allowed.filter((z) => /^[a-f0-9]{32}$/.test(z))) || "''"})`;
  const where = `e.client_ip = ? AND e.datetime >= ? AND e.zone_id IN ${zoneSet}`;
  const args = [ip, since(hours)];
  const bucketLen = hours <= 72 ? 13 : 10;
  const [summary, byZone, byAction, timeline, paths, rules, uas, techniques, hosts, events, related] = await db.batch([
    db.prepare(`SELECT COUNT(*) AS events, SUM(${MIT}) AS mitigated, MIN(e.datetime) AS first, MAX(e.datetime) AS last,
                  GROUP_CONCAT(DISTINCT e.country) AS countries, MAX(e.client_asn) AS asn, MAX(e.client_asn_desc) AS asn_desc,
                  SUM(${SUSP}) AS suspicious, SUM(${SUSP} AND ${ORIGIN_OK}) AS exposed, COUNT(DISTINCT e.path) AS paths,
                  SUM((COALESCE(e.hunt_flags,0) & ${FLAG.LOGIN}) > 0) AS login_events
                FROM security_events e WHERE ${where}`).bind(...args),
    db.prepare(`SELECT z.name AS key, COUNT(*) AS n FROM security_events e JOIN zones z ON z.id = e.zone_id
                WHERE ${where} GROUP BY z.name ORDER BY n DESC`).bind(...args),
    db.prepare(`SELECT e.action AS key, COUNT(*) AS n FROM security_events e WHERE ${where} GROUP BY 1 ORDER BY n DESC`).bind(...args),
    db.prepare(`SELECT substr(e.datetime, 1, ${bucketLen}) AS bucket, e.action, COUNT(*) AS n FROM security_events e
                WHERE ${where} GROUP BY 1, 2 ORDER BY 1`).bind(...args),
    db.prepare(`SELECT e.path AS key, COUNT(*) AS n, MAX(e.hunt_match) AS label FROM security_events e WHERE ${where}
                GROUP BY 1 ORDER BY n DESC LIMIT 20`).bind(...args),
    db.prepare(`SELECT e.rule_id AS key, COALESCE(MAX(r.description), NULLIF(MAX(e.description),''), e.rule_id) AS label,
                  MAX(e.source) AS source, COUNT(*) AS n
                FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                WHERE ${where} AND e.rule_id <> '' GROUP BY e.rule_id ORDER BY n DESC LIMIT 20`).bind(...args),
    db.prepare(`SELECT e.user_agent AS key, COUNT(*) AS n FROM security_events e WHERE ${where} GROUP BY 1 ORDER BY n DESC LIMIT 10`).bind(...args),
    db.prepare(`SELECT e.mitre AS key, COUNT(*) AS n FROM security_events e WHERE ${where} AND e.mitre IS NOT NULL
                GROUP BY 1 ORDER BY n DESC`).bind(...args),
    db.prepare(`SELECT e.host AS key, COUNT(*) AS n FROM security_events e WHERE ${where} GROUP BY 1 ORDER BY n DESC LIMIT 20`).bind(...args),
    db.prepare(`SELECT e.*, z.name AS zone_name, r.description AS rule_description FROM security_events e
                JOIN zones z ON z.id = e.zone_id LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                WHERE ${where} ORDER BY e.datetime DESC LIMIT 200`).bind(...args),
    // Outros IPs do mesmo ASN que também geraram eventos (possível infraestrutura relacionada).
    // Filtra por zona+período (índice zone_id,datetime) em vez de varrer a tabela inteira por ASN.
    db.prepare(`SELECT e.client_ip AS key, COUNT(*) AS n, MAX(e.country) AS country FROM security_events e
                WHERE e.zone_id IN ${zoneSet} AND e.datetime >= ?
                  AND e.client_asn = (SELECT client_asn FROM security_events WHERE client_ip = ? AND client_asn IS NOT NULL LIMIT 1)
                  AND e.client_ip <> ?
                GROUP BY 1 ORDER BY n DESC LIMIT 15`).bind(since(hours), ip, ip),
  ]);
  const tset = new Map<string, number>();
  for (const r of techniques.results as any[]) for (const t of String(r.key).split(",")) tset.set(t, (tset.get(t) || 0) + r.n);
  return {
    ip, hours, bucket: bucketLen === 13 ? "hour" : "day",
    allowlisted: allowlist(env).includes(ip),
    summary: summary.results[0], byZone: byZone.results, byAction: byAction.results, timeline: timeline.results,
    paths: paths.results, rules: rules.results, uas: uas.results, hosts: hosts.results, events: events.results,
    techniques: [...tset.entries()].map(([id, n]) => ({ ...TECHNIQUES[id], id, n })),
    relatedAsn: related.results,
  };
}

// ===================================================================== Tráfego e origem (GraphQL ao vivo)

interface Section<T> { ok: boolean; data?: T; error?: string }
async function section<T>(fn: () => Promise<T>): Promise<Section<T>> {
  try { return { ok: true, data: await fn() }; }
  catch (e) { return { ok: false, error: (e as Error).message }; }
}

export async function trafficReport(env: Env, zoneId: string, hours: number) {
  // Limites do dataset adaptativo para a zona (variam por plano).
  let maxDuration = 86400, notOlderThan = 86400 * 3;
  const limits = await section(async () => {
    const d = await graphql<any>(env, `query($z: string) { viewer { zones(filter: { zoneTag: $z }) { settings {
      httpRequestsAdaptiveGroups { maxDuration notOlderThan } } } } }`, { z: zoneId });
    const s = d?.viewer?.zones?.[0]?.settings?.httpRequestsAdaptiveGroups;
    if (s) { maxDuration = Number(s.maxDuration) || maxDuration; notOlderThan = Number(s.notOlderThan) || notOlderThan; }
    return { maxDuration, notOlderThan };
  });

  const effSeconds = Math.min(hours * 3600, maxDuration, notOlderThan - 300);
  const to = new Date(Date.now() - 60_000);
  const from = new Date(to.getTime() - effSeconds * 1000);
  const filter = { datetime_geq: from.toISOString(), datetime_leq: to.toISOString() };
  const useHour = effSeconds > 6 * 3600;
  const timeDim = useHour ? "datetimeHour" : "datetimeFifteenMinutes";

  const q = (body: string) => graphql<any>(env,
    `query($z: string, $f: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject) { viewer { zones(filter: { zoneTag: $z }) { ${body} } } }`,
    { z: zoneId, f: filter }).then((d) => d?.viewer?.zones?.[0] ?? {});

  const [timeline, cache, tls, err52x, slowPaths, hosts, countries, http] = await Promise.all([
    section(async () => {
      const z = await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 10000, orderBy: [${timeDim}_ASC]) {
        count dimensions { ${timeDim} edgeResponseStatus } }`);
      const acc = new Map<string, Record<string, number>>();
      for (const r of z.g ?? []) {
        const t = r.dimensions[timeDim];
        const cls = `${Math.floor(r.dimensions.edgeResponseStatus / 100)}xx`;
        const o = acc.get(t) || {};
        o[cls] = (o[cls] || 0) + r.count;
        acc.set(t, o);
      }
      return [...acc.entries()].map(([t, v]) => ({ t, ...v }));
    }),
    section(async () => (await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 50, orderBy: [count_DESC]) {
        count dimensions { cacheStatus } }`)).g?.map((r: any) => ({ key: r.dimensions.cacheStatus, n: r.count })) ?? []),
    section(async () => (await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 20, orderBy: [count_DESC]) {
        count dimensions { clientSSLProtocol } }`)).g?.map((r: any) => ({ key: r.dimensions.clientSSLProtocol || "none", n: r.count })) ?? []),
    section(async () => {
      const z = await graphql<any>(env, `query($z: string, $f: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject) { viewer {
        zones(filter: { zoneTag: $z }) { g: httpRequestsAdaptiveGroups(filter: $f, limit: 500, orderBy: [count_DESC]) {
          count dimensions { clientRequestHTTPHost edgeResponseStatus } } } } }`,
        { z: zoneId, f: { ...filter, edgeResponseStatus_geq: 520, edgeResponseStatus_leq: 530 } });
      const acc = new Map<string, Record<string, number> & { host: string; total: number }>();
      for (const r of z?.viewer?.zones?.[0]?.g ?? []) {
        const h = r.dimensions.clientRequestHTTPHost;
        const o = acc.get(h) || ({ host: h, total: 0 } as any);
        o[String(r.dimensions.edgeResponseStatus)] = (o[String(r.dimensions.edgeResponseStatus)] || 0) + r.count;
        o.total += r.count;
        acc.set(h, o);
      }
      return [...acc.values()].sort((a, b) => b.total - a.total);
    }),
    section(async () => (await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 20, orderBy: [avg_originResponseDurationMs_DESC]) {
        count avg { originResponseDurationMs } dimensions { clientRequestHTTPHost clientRequestPath } }`)).g
        ?.filter((r: any) => r.count >= 3)
        .map((r: any) => ({ host: r.dimensions.clientRequestHTTPHost, path: r.dimensions.clientRequestPath, n: r.count, avg_ms: Math.round(r.avg.originResponseDurationMs) })) ?? []),
    section(async () => (await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 15, orderBy: [count_DESC]) {
        count dimensions { clientRequestHTTPHost } }`)).g?.map((r: any) => ({ key: r.dimensions.clientRequestHTTPHost, n: r.count })) ?? []),
    section(async () => (await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 15, orderBy: [count_DESC]) {
        count dimensions { clientCountryName } }`)).g?.map((r: any) => ({ key: r.dimensions.clientCountryName, n: r.count })) ?? []),
    section(async () => (await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 10, orderBy: [count_DESC]) {
        count dimensions { clientRequestHTTPProtocol } }`)).g?.map((r: any) => ({ key: r.dimensions.clientRequestHTTPProtocol, n: r.count })) ?? []),
  ]);

  return {
    window: {
      requestedHours: hours, effectiveHours: Math.round((effSeconds / 3600) * 10) / 10, from: filter.datetime_geq, to: filter.datetime_leq,
      granularity: useHour ? "hour" : "15min", limits: limits.ok ? limits.data : null,
    },
    timeline, cache, tls, err52x, slowPaths, hosts, countries, http,
  };
}

// ===================================================================== Saúde da ingestão e cotas

export async function healthReport(env: Env) {
  const db = env.DB;
  // Todas as consultas abaixo usam índices ou tabelas pequenas: a aba de saúde não pode, ela mesma, gastar a cota.
  const since14 = new Date(Date.now() - 14 * 86400_000).toISOString().slice(0, 10);
  const [zones, daily, usage, pending, totals, approx] = await db.batch([
    db.prepare(`SELECT z.id, z.name, z.plan, se.last_run AS events_last_run, se.last_ts AS events_last_ts, se.last_error AS events_error,
                  sc.last_run AS config_last_run, sc.last_error AS config_error,
                  (SELECT MIN(datetime) FROM security_events e WHERE e.zone_id = z.id) AS oldest,
                  (SELECT MAX(datetime) FROM security_events e WHERE e.zone_id = z.id) AS newest,
                  (SELECT COALESCE(SUM(events),0) FROM ingest_daily i WHERE i.zone_id = z.id AND i.day >= ?) AS last14d
                FROM zones z LEFT JOIN sync_state se ON se.zone_id = z.id AND se.kind = 'events'
                LEFT JOIN sync_state sc ON sc.zone_id = z.id AND sc.kind = 'config' ORDER BY z.name`).bind(since14),
    db.prepare(`SELECT i.day, z.name AS zone, i.events AS n FROM ingest_daily i JOIN zones z ON z.id = i.zone_id
                WHERE i.day >= ? ORDER BY i.day`).bind(since14),
    db.prepare(`SELECT * FROM usage_daily WHERE day >= ? ORDER BY day`).bind(since14),
    db.prepare(`SELECT COUNT(*) AS n FROM security_events WHERE hunt_flags IS NULL`),
    db.prepare(`SELECT (SELECT COUNT(*) FROM dns_records) AS dns, (SELECT COUNT(*) FROM rules) AS rules,
                  (SELECT COUNT(*) FROM rulesets) AS rulesets`),
    // MAX/MIN(rowid) são O(1); a diferença aproxima o total sem varrer a tabela.
    db.prepare(`SELECT COALESCE((SELECT MAX(rowid) FROM security_events) - (SELECT MIN(rowid) FROM security_events) + 1, 0) AS events_approx,
                  (SELECT datetime FROM security_events ORDER BY rowid LIMIT 1) AS oldest`),
  ]);
  const budget = await getBudget(env, db);
  const ap: any = approx.results[0] || {};
  return {
    config: {
      retentionDays: Number(env.RETENTION_DAYS ?? 180), backfillHours: Number(env.BACKFILL_HOURS ?? 72),
      allowlist: allowlist(env), allowedZones: (env.ALLOWED_ZONES ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    },
    budget,
    zones: zones.results,
    daily: daily.results,
    usage: usage.results,
    pendingClassification: (pending.results[0] as any)?.n ?? 0,
    totals: { ...(totals.results[0] as any), events: ap.events_approx ?? 0, oldest: ap.oldest ?? null },
  };
}
