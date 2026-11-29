// Agregador: lê o D1 e devolve linhas já agrupadas. Poucas consultas, todas dentro do índice (zone_id, datetime),
// em um único batch. Nada aqui interpreta o resultado; isso é do analisador.

import type { Env } from "../env";
import { CHALLENGE_SOLVED, MITIGATION_ACTIONS, PASS_ACTIONS, THREAT_MASK, sqlList } from "../hunting";
import { EXPECTED_UNPROXIED } from "../posture";

const A = "COALESCE(e.action,'')";
const MIT = `${A} IN (${sqlList(MITIGATION_ACTIONS)})`;
const PASSA = `${A} IN (${sqlList(PASS_ACTIONS)})`;
const SOLVED = `${A} IN (${sqlList(CHALLENGE_SOLVED)})`;
const SUSP = `((COALESCE(e.hunt_flags,0) & ${THREAT_MASK}) > 0)`;
const ESC = `(${SUSP} AND NOT (${MIT}))`;
const REACH = "(e.origin_status BETWEEN 200 AND 299 OR e.origin_status >= 500)";
const AC = `CASE WHEN ${MIT} THEN 'm' WHEN ${A} = 'log' THEN 'l' WHEN ${PASSA} THEN 'p' WHEN ${SOLVED} THEN 's' ELSE 'o' END`;
const OB = "CASE WHEN e.origin_status BETWEEN 200 AND 299 THEN 2 WHEN e.origin_status BETWEEN 300 AND 399 THEN 3 WHEN e.origin_status BETWEEN 400 AND 499 THEN 4 WHEN e.origin_status >= 500 THEN 5 ELSE 0 END";
const SQ = "COALESCE(e.sqli_score BETWEEN 1 AND 20, 0)";
const XS = "COALESCE(e.xss_score BETWEEN 1 AND 20, 0)";
const RC = "COALESCE(e.rce_score BETWEEN 1 AND 20, 0)";
// Padrão que casou na categoria "payload" (ex.: "payload:union select" → "union select"); o conjunto é limitado pela lista do motor.
const AFTER = "SUBSTR(e.hunt_match, INSTR(e.hunt_match,'payload:')+8)";
const PTOK = `CASE WHEN INSTR(COALESCE(e.hunt_match,''),'payload:') > 0 THEN SUBSTR(${AFTER}, 1, INSTR(${AFTER} || ',', ',') - 1) ELSE '' END`;

type R = Record<string, any>;

export interface Raw {
  zones: { id: string; name: string; plan: string | null }[];
  totals: R[];
  ips: R;
  daily: R[];
  matrix: R[];
  endpoints: R[];
  countries: R[];
  asns: R[];
  evidence: R[];
  logRules: R[];
  skipRules: R[];
  incidents: R[];
  unproxied: { zone: string; name: string }[];
}

/** Janela de tempo e fuso do relatório. Os parâmetros ?1..?4 são comuns a todas as consultas. */
export interface Win { from: string; to: string; prevFrom: string; utcOffsetHours: number }

export async function aggregate(env: Env, zoneIds: string[], w: Win): Promise<Raw> {
  const db = env.DB;
  const zin = zoneIds.map((_, i) => `?${i + 5}`).join(",");
  const args = [w.from, w.to, w.prevFrom, `${w.utcOffsetHours >= 0 ? "+" : "-"}${Math.abs(w.utcOffsetHours)} hours`, ...zoneIds];
  const P = (sql: string) => db.prepare(sql).bind(...args);
  const cur = `e.zone_id IN (${zin}) AND e.datetime >= ?1 AND e.datetime < ?2`;
  const both = `e.zone_id IN (${zin}) AND e.datetime >= ?3 AND e.datetime < ?2`;
  const sums = (cond: string) => `
    SUM(${cond}) AS ev,
    SUM(${cond} AND ${MIT}) AS mit,
    SUM(${cond} AND ${A} = 'log') AS mon,
    SUM(${cond} AND ${PASSA}) AS pass,
    SUM(${cond} AND ${ESC}) AS esc,
    SUM(${cond} AND ${ESC} AND ${REACH}) AS reach`;
  const prevSums = (cond: string) => `
    SUM(${cond}) AS pev,
    SUM(${cond} AND ${MIT}) AS pmit,
    SUM(${cond} AND ${A} = 'log') AS pmon,
    SUM(${cond} AND ${PASSA}) AS ppass,
    SUM(${cond} AND ${ESC}) AS pesc,
    SUM(${cond} AND ${ESC} AND ${REACH}) AS preach`;

  const [totals, ips, daily, matrix, endpoints, countries, asns, evidence, logRules, skipRules, zonesR] = await db.batch([
    P(`SELECT e.zone_id AS zone, ${sums("e.datetime >= ?1")}, ${prevSums("e.datetime < ?1")}
         FROM security_events e WHERE ${both} GROUP BY e.zone_id`),
    P(`SELECT COUNT(DISTINCT CASE WHEN e.datetime >= ?1 THEN e.client_ip END) AS cur,
              COUNT(DISTINCT CASE WHEN e.datetime < ?1 THEN e.client_ip END) AS prev
         FROM security_events e WHERE ${both} AND (${SUSP} OR ${MIT})`),
    P(`SELECT SUBSTR(DATETIME(e.datetime, ?4), 1, 10) AS day, COUNT(*) AS ev, SUM(${MIT}) AS mit,
              SUM(${A} = 'log') AS mon, SUM(${ESC}) AS esc
         FROM security_events e WHERE ${cur} GROUP BY 1 ORDER BY 1`),
    P(`SELECT COALESCE(e.hunt_flags,0) AS f, ${SQ} AS sq, ${XS} AS xs, ${RC} AS rc, ${PTOK} AS ptok,
              COALESCE(e.source,'') AS src, ${AC} AS ac, ${OB} AS ob, ${SUSP} AS susp, COUNT(*) AS n
         FROM security_events e WHERE ${cur} GROUP BY 1,2,3,4,5,6,7,8,9 ORDER BY n DESC LIMIT 4000`),
    P(`SELECT COALESCE(e.host,'') AS host, COALESCE(e.method,'') AS method, COALESCE(e.path,'') AS path,
              COUNT(*) AS n, SUM(${MIT}) AS mit, SUM(${ESC}) AS esc, SUM(${ESC} AND ${REACH}) AS reach
         FROM security_events e WHERE ${cur} AND (${SUSP} OR ${MIT}) GROUP BY 1,2,3 ORDER BY n DESC LIMIT 400`),
    P(`SELECT COALESCE(e.country,'') AS c, COUNT(*) AS n, SUM(${ESC}) AS esc
         FROM security_events e WHERE ${cur} AND (${SUSP} OR ${MIT}) GROUP BY 1 ORDER BY n DESC LIMIT 12`),
    P(`SELECT COALESCE(e.client_asn,'') AS asn, MAX(e.client_asn_desc) AS d, COUNT(*) AS n, SUM(${ESC}) AS esc
         FROM security_events e WHERE ${cur} AND (${SUSP} OR ${MIT}) GROUP BY 1 ORDER BY n DESC LIMIT 12`),
    P(`SELECT COALESCE(e.host,'') AS host, COALESCE(e.method,'') AS method, COALESCE(e.path,'') AS path,
              ${A} AS action, COALESCE(e.rule_id,'') AS rule_id, COALESCE(e.origin_status,0) AS os,
              COALESCE(e.hunt_flags,0) AS f, MAX(${SQ}) AS sq, MAX(${XS}) AS xs, MAX(${RC}) AS rc, MAX(${PTOK}) AS ptok,
              COALESCE(e.source,'') AS src, MAX(e.hunt_match) AS hm, MAX(e.query) AS q,
              COALESCE(MAX(r.description), NULLIF(MAX(e.description),'')) AS rd, COUNT(*) AS n
         FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
        WHERE ${cur} AND ${ESC} GROUP BY 1,2,3,4,5,6,7,12 ORDER BY n DESC LIMIT 150`),
    P(`SELECT e.rule_id AS rule_id, COALESCE(MAX(r.description), NULLIF(MAX(e.description),''), e.rule_id) AS rd, MAX(e.source) AS src,
              COUNT(*) AS n, SUM(${SUSP}) AS susp, SUM(${SUSP} AND ${REACH}) AS reach
         FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
        WHERE ${cur} AND ${A} = 'log' AND e.rule_id <> '' GROUP BY e.rule_id HAVING susp > 0 ORDER BY susp DESC, n DESC LIMIT 8`),
    P(`SELECT e.rule_id AS rule_id, COALESCE(MAX(r.description), NULLIF(MAX(e.description),''), e.rule_id) AS rd, MAX(e.source) AS src,
              COUNT(*) AS n, SUM(${SUSP}) AS susp, SUM(${SUSP} AND ${REACH}) AS reach
         FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
        WHERE ${cur} AND ${PASSA} AND e.rule_id <> '' GROUP BY e.rule_id HAVING susp > 0 ORDER BY susp DESC, n DESC LIMIT 8`),
    P(`SELECT id, name, plan FROM zones e WHERE e.id IN (${zin}) ORDER BY name`),
  ]);
  const zones = (zonesR.results as R[]).map((z) => ({ id: String(z.id), name: String(z.name), plan: (z.plan as string | null) ?? null }));

  // Incidentes e DNS: tabelas pequenas. Falha aqui (migração ausente) não derruba o relatório.
  let incidents: R[] = [];
  let unproxied: { zone: string; name: string }[] = [];
  try {
    const [inc, dns] = await db.batch([
      P(`SELECT severity, status, COUNT(*) AS n, SUM(exposed > 0) AS ex
           FROM incidents e WHERE e.zone_id IN (${zin}) AND e.last_seen >= ?1 AND e.first_seen < ?2 GROUP BY severity, status`),
      P(`SELECT zone_id, name, type FROM dns_records e WHERE e.zone_id IN (${zin}) AND type IN ('A','AAAA','CNAME') AND COALESCE(proxied,0) = 0`),
    ]);
    incidents = inc.results as R[];
    const zname = new Map(zones.map((z) => [z.id, z.name.toLowerCase()]));
    const seen = new Set<string>();
    for (const r of dns.results as R[]) {
      const zn = zname.get(String(r.zone_id)) ?? "";
      const label = String(r.name).toLowerCase().replace(new RegExp(`\\.${zn.replace(/\./g, "\\.")}$`), "");
      if (EXPECTED_UNPROXIED.test(label)) continue;
      const key = `${r.zone_id}|${r.name}`;
      if (!seen.has(key)) { seen.add(key); unproxied.push({ zone: String(r.zone_id), name: String(r.name) }); }
    }
  } catch { /* segue sem incidentes/DNS */ }

  return {
    zones, totals: totals.results as R[], ips: (ips.results as R[])[0] ?? {}, daily: daily.results as R[],
    matrix: matrix.results as R[], endpoints: endpoints.results as R[], countries: countries.results as R[],
    asns: asns.results as R[], evidence: evidence.results as R[], logRules: logRules.results as R[],
    skipRules: skipRules.results as R[], incidents, unproxied,
  };
}
