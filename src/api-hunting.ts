// Rotas analíticas: ações/regras, hunting MITRE ATT&CK, investigação de IP,
// tráfego/origem (GraphQL ao vivo) e saúde da ingestão.

import type { Env } from "./env";
import { graphql } from "./cf";
import { getBudget } from "./usage";
import {
  BLOCK_ACTIONS, CHALLENGE_FAILED, CHALLENGE_ISSUED, CHALLENGE_SOLVED, FLAG, MITIGATION_ACTIONS, PASS_ACTIONS,
  TECHNIQUES, THREAT_MASK, TACTICS, sqlList, uaTool,
} from "./hunting";
import { tr } from "./i18n";

const MIT = `e.action IN (${sqlList(MITIGATION_ACTIONS)})`;
const BLK = `e.action IN (${sqlList(BLOCK_ACTIONS)})`;
const CHI = `e.action IN (${sqlList(CHALLENGE_ISSUED)})`;
const CHS = `e.action IN (${sqlList(CHALLENGE_SOLVED)})`;
const CHF = `e.action IN (${sqlList(CHALLENGE_FAILED)})`;
const PASS = `e.action IN (${sqlList(PASS_ACTIONS)})`;
const SUSP = `(COALESCE(e.hunt_flags,0) & ${THREAT_MASK}) > 0`;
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

/** Técnicas decididas por agregação (volume e vários hosts), não por evento isolado. */
const AGGREGATED = new Set(["T1110", "T1110.001", "T1110.003", "T1499", "T1595.001"]);

/** Produtos do WAF que geram eventos, em português. */
const SOURCE_PT: Record<string, string> = {
  waf: tr("Regras gerenciadas (WAF)"), firewallmanaged: tr("Regras gerenciadas (WAF)"), firewallcustom: tr("Regras personalizadas"),
  ratelimit: "Rate limiting", l7ddos: tr("Proteção DDoS HTTP"), bic: tr("Verificação de integridade do navegador"),
  hot: tr("Proteção contra hotlink"), securitylevel: tr("Nível de segurança"), uablock: tr("Bloqueio de user-agent"),
  zonelockdown: tr("Bloqueio de zona"), ipaccessrule: tr("Regras de acesso por IP"), iprange: "Intervalo de IPs",
  asn: tr("Regra por ASN"), country: tr("Regra por país"), botfight: "Bot Fight Mode", botmanagement: "Bot Management",
  apishield: "API Shield", dlp: tr("Prevenção de perda de dados"), linkmaze: "AI Labyrinth (link maze)",
};

export async function huntingReport(env: Env, zoneId: string, p: URLSearchParams) {
  const db = env.DB;
  const hours = clampInt(p.get("hours"), 24, 1, 24 * 365);
  const burst = clampInt(p.get("burst"), 100, 5, 100000);
  const windowMin = clampInt(p.get("window"), 5, 1, 60);
  const loginMin = clampInt(p.get("login"), 10, 2, 100000);
  const b = base(env, zoneId, hours);

  const F = (f: number) => `(COALESCE(e.hunt_flags,0) & ${f}) > 0`;
  const binExpr = `CAST(strftime('%s', e.datetime) AS INTEGER) / ${windowMin * 60}`;

  // Uma varredura só calcula todas as técnicas guardadas por evento (coluna `mitre`).
  const eventTechs = Object.keys(TECHNIQUES).filter((id) => !AGGREGATED.has(id));
  const techCols = eventTechs.map((id, i) => {
    const c = `instr(',' || COALESCE(e.mitre,'') || ',', ',${id},') > 0`;
    return `SUM(${c}) AS e${i}, COUNT(DISTINCT CASE WHEN ${c} THEN e.client_ip END) AS i${i},
            SUM(${c} AND ${MIT}) AS m${i}, SUM(${c} AND ${ORIGIN_OK}) AS o${i}`;
  }).join(",\n            ");

  const THREAT_ROW = `(COALESCE(e.hunt_flags,0) & ${THREAT_MASK}) > 0`;
  const CRIT_FLAGS = FLAG.PAYLOAD | FLAG.TRAVERSAL | FLAG.ATTACK_SCORE | FLAG.CMD_EXEC | FLAG.WEBSHELL | FLAG.XSS;
  const EXPOSE_FLAGS = FLAG.SENSITIVE | FLAG.PAYLOAD | FLAG.TRAVERSAL | FLAG.SECRETS | FLAG.CLOUD_META | FLAG.WEBSHELL | FLAG.CMD_EXEC;

  const [techRow, triage, probes, uaRows, brute, bursts, samples, pending, coverage, scoreRows, botRows, ja4Rows, leakedRows, sourceRows] = await db.batch([
    db.prepare(`SELECT COUNT(*) AS total, ${techCols} FROM security_events e WHERE ${b.sql}`).bind(...b.args),
    db.prepare(`SELECT e.client_ip AS ip, MAX(e.country) AS country, MAX(e.client_asn) AS asn, MAX(e.client_asn_desc) AS asn_desc,
                  COUNT(*) AS events, SUM(${MIT}) AS mitigated, SUM(NOT ${MIT}) AS not_mitigated,
                  SUM(${F(FLAG.PAYLOAD | FLAG.TRAVERSAL)}) AS payload, SUM(${F(FLAG.SENSITIVE | FLAG.SECRETS | FLAG.CLOUD_META)}) AS sensitive,
                  SUM(${F(FLAG.SCANNER_UA | FLAG.IP_SCAN)}) AS scanner, SUM(${F(FLAG.LOGIN)}) AS login,
                  SUM(${F(EXPOSE_FLAGS)} AND ${ORIGIN_OK}) AS exposed,
                  SUM(${F(FLAG.ATTACK_SCORE)}) AS attack, SUM(${F(FLAG.CMD_EXEC | FLAG.XSS | FLAG.WEBSHELL)}) AS exec,
                  SUM(${F(FLAG.LEAKED_CRED)}) AS leaked, SUM(${F(FLAG.TOR)}) AS tor, SUM(${F(FLAG.BOT_LOW)}) AS bot,
                  SUM(${F(CRIT_FLAGS)} AND NOT ${MIT}) AS crit_pass, SUM(${THREAT_ROW}) AS threat,
                  COUNT(DISTINCT e.host) AS hosts, GROUP_CONCAT(DISTINCT e.host) AS host_list,
                  GROUP_CONCAT(DISTINCT e.mitre) AS mitre, MIN(e.datetime) AS first, MAX(e.datetime) AS last
                FROM security_events e WHERE ${b.sql} AND e.client_ip IS NOT NULL
                GROUP BY e.client_ip
                HAVING threat > 0 OR bot > 0 OR mitigated > 0
                ORDER BY events DESC LIMIT 500`).bind(...b.args),
    db.prepare(`SELECT e.host, e.path, COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT}) AS mitigated,
                  SUM(${ORIGIN_OK}) AS origin_2xx, MAX(e.hunt_match) AS matched, MAX(e.datetime) AS last
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.SENSITIVE | FLAG.TRAVERSAL | FLAG.SECRETS | FLAG.WEBSHELL | FLAG.REMOTE_SVC | FLAG.FINGERPRINT)}
                GROUP BY e.host, e.path ORDER BY origin_2xx DESC, events DESC LIMIT 100`).bind(...b.args),
    db.prepare(`SELECT e.user_agent AS ua, COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT}) AS mitigated,
                  SUM(${ORIGIN_OK}) AS origin_2xx
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.SCANNER_UA | FLAG.GENERIC_UA)}
                GROUP BY e.user_agent ORDER BY events DESC LIMIT 1000`).bind(...b.args),
    db.prepare(`SELECT ip, SUM(n) AS attempts, MAX(n) AS peak, COUNT(*) AS windows, MAX(paths) AS paths,
                  SUM(mitigated) AS mitigated, GROUP_CONCAT(hosts) AS hosts, MAX(last) AS last, MAX(leaked) AS leaked
                FROM (SELECT e.client_ip AS ip, ${binExpr} AS bin, COUNT(*) AS n, COUNT(DISTINCT e.path) AS paths,
                        SUM(${MIT}) AS mitigated, GROUP_CONCAT(DISTINCT e.host) AS hosts, MAX(e.datetime) AS last,
                        SUM(${F(FLAG.LEAKED_CRED)}) AS leaked
                      FROM security_events e WHERE ${b.sql} AND ${F(FLAG.LOGIN | FLAG.LEAKED_CRED)} AND e.client_ip IS NOT NULL
                      GROUP BY 1, 2)
                GROUP BY ip HAVING attempts >= ? ORDER BY attempts DESC LIMIT 50`).bind(...b.args, loginMin),
    db.prepare(`SELECT e.client_ip AS ip, ${binExpr} AS bin, COUNT(*) AS n, COUNT(DISTINCT e.path) AS paths,
                  SUM(${MIT}) AS mitigated, GROUP_CONCAT(DISTINCT e.host) AS hosts, MAX(e.country) AS country
                FROM security_events e WHERE ${b.sql} AND e.client_ip IS NOT NULL
                GROUP BY 1, 2 HAVING n >= ? ORDER BY n DESC LIMIT 50`).bind(...b.args, burst),
    db.prepare(`SELECT e.datetime, e.client_ip, e.country, e.host, e.method, e.path, e.query, e.user_agent, e.action,
                  e.source, e.rule_id, e.hunt_match, e.edge_status, e.origin_status, e.ray_name
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.PAYLOAD | FLAG.TRAVERSAL | FLAG.CMD_EXEC | FLAG.XSS | FLAG.DOWNLOAD | FLAG.OBFUSCATION)}
                ORDER BY (NOT ${MIT}) DESC, e.datetime DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT COUNT(*) AS n FROM security_events WHERE zone_id = ? AND hunt_flags IS NULL`).bind(zoneId),
    // Quantos eventos trazem cada sinal do WAF (depende do plano da zona).
    db.prepare(`SELECT COUNT(*) AS total, SUM(e.attack_score IS NOT NULL) AS attack, SUM(e.bot_score IS NOT NULL) AS bot,
                  SUM(e.ja4 IS NOT NULL) AS ja4, SUM(e.ip_class IS NOT NULL) AS ip_class, SUM(e.leaked_cred IS NOT NULL) AS leaked
                FROM security_events e WHERE ${b.sql}`).bind(...b.args),
    // Ataques apontados pelo Attack Score (1–50): os que passaram primeiro, do mais provável ao menos.
    db.prepare(`SELECT e.datetime, e.client_ip, e.country, e.host, e.method, e.path, e.query, e.action, e.source, e.attack_score,
                  e.sqli_score, e.xss_score, e.rce_score, e.bot_score, e.origin_status, e.description
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.ATTACK_SCORE | FLAG.LIKELY_ATTACK)}
                ORDER BY (NOT ${MIT}) DESC, COALESCE(e.attack_score, 99) ASC, e.datetime DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT e.client_ip AS ip, MAX(e.country) AS country, COUNT(*) AS events, MIN(e.bot_score) AS min_score,
                  COUNT(DISTINCT e.user_agent) AS uas, COUNT(DISTINCT e.ja4) AS ja4s, SUM(${MIT}) AS mitigated,
                  COUNT(DISTINCT e.host) AS hosts, MAX(e.datetime) AS last
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.BOT_LOW)} AND e.client_ip IS NOT NULL
                GROUP BY e.client_ip ORDER BY events DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT e.ja4 AS ja4, COUNT(DISTINCT e.client_ip) AS ips, COUNT(*) AS events, COUNT(DISTINCT e.user_agent) AS uas,
                  SUM(${MIT}) AS mitigated, MIN(e.bot_score) AS min_score, SUM(${THREAT_ROW}) AS threat,
                  MAX(e.user_agent) AS ua, MAX(e.datetime) AS last
                FROM security_events e WHERE ${b.sql} AND e.ja4 IS NOT NULL AND e.ja4 != ''
                GROUP BY e.ja4 HAVING threat > 0 OR ips >= 3 ORDER BY ips DESC, events DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT e.host, e.client_ip AS ip, COUNT(*) AS events, GROUP_CONCAT(DISTINCT e.leaked_cred) AS result,
                  SUM(${MIT}) AS mitigated, MAX(e.datetime) AS last
                FROM security_events e WHERE ${b.sql} AND ${F(FLAG.LEAKED_CRED)}
                GROUP BY e.host, e.client_ip ORDER BY events DESC LIMIT 50`).bind(...b.args),
    db.prepare(`SELECT e.source, COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT}) AS mitigated,
                  SUM(${ORIGIN_OK}) AS origin_2xx
                FROM security_events e WHERE ${b.sql} GROUP BY e.source ORDER BY events DESC`).bind(...b.args),
  ]);

  // Triagem por IP: severidade combina o conteúdo da requisição com os sinais do WAF.
  const sevOrder: Record<Sev, number> = { "Crítica": 1, "Alta": 2, "Média": 3, "Baixa": 4 };
  const triageRows = (triage.results as any[]).map((r) => {
    let severity: Sev = "Baixa";
    let reason = tr("Somente eventos mitigados");
    if (r.crit_pass > 0) {
      severity = "Crítica";
      reason = r.attack > 0 ? tr("Ataque apontado pelo WAF Attack Score não mitigado")
        : r.exec > 0 ? tr("Injeção de comando ou web shell não mitigada") : tr("Payload de exploração não mitigado");
    }
    else if (r.exposed > 0) { severity = "Crítica"; reason = tr("Arquivo sensível ou payload respondido com 2xx pela origem"); }
    else if (r.leaked > 0 && r.not_mitigated > 0) { severity = "Alta"; reason = tr("Login com credencial vazada não mitigado"); }
    else if (r.not_mitigated > 0 && r.sensitive > 0) { severity = "Alta"; reason = tr("Sondagem de arquivos sensíveis não mitigada"); }
    else if (r.tor > 0 && r.not_mitigated > 0 && r.threat > 0) { severity = "Alta"; reason = tr("Origem Tor com sinal de ataque não mitigado"); }
    else if (r.scanner > 0) { severity = "Média"; reason = "Ferramenta de varredura identificada"; }
    else if (r.bot > 0) { severity = "Média"; reason = tr("Bot Score indica tráfego automatizado"); }
    else if (r.threat > 0) { severity = "Média"; reason = tr("Sinal de ataque, porém mitigado"); }
    const mitre = new Set(String(r.mitre || "").split(",").filter(Boolean));
    if (r.hosts >= 3 && r.threat > 0) mitre.add("T1595.001");
    return {
      ...r, severity, reason, priority: sevOrder[severity],
      mitre: [...mitre],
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

  const bruteRows = (brute.results as any[]).map((r) => ({ ...r, hosts: [...new Set(String(r.hosts || "").split(",").filter(Boolean))] }));
  const burstRows = (bursts.results as any[]).map((r) => ({
    ...r, start: new Date(r.bin * windowMin * 60_000).toISOString(), hosts: String(r.hosts || "").split(",").filter(Boolean),
  }));

  // Técnicas guardadas por evento.
  const trow = (techRow.results[0] ?? {}) as Record<string, number>;
  const stat = (events: number, ips: number, mitigated: number, origin: number | null) =>
    ({ events: events || 0, ips: ips || 0, mitigated: mitigated || 0, not_mitigated: (events || 0) - (mitigated || 0), origin_2xx: origin });
  const results = new Map<string, ReturnType<typeof stat>>();
  eventTechs.forEach((id, i) => results.set(id, stat(trow[`e${i}`], trow[`i${i}`], trow[`m${i}`], trow[`o${i}`] || 0)));

  // Técnicas decididas por agregação.
  const sumOf = (rows: any[], ev: (r: any) => number, mit: (r: any) => number) => {
    const events = rows.reduce((s, r) => s + ev(r), 0);
    const mitigated = rows.reduce((s, r) => s + mit(r), 0);
    return stat(events, rows.length, mitigated, null);
  };
  const single = bruteRows.filter((r) => r.hosts.length <= 1);
  const spray = bruteRows.filter((r) => r.hosts.length >= 2);
  results.set("T1110", sumOf(bruteRows, (r) => r.attempts, (r) => r.mitigated));
  results.set("T1110.001", sumOf(single, (r) => r.attempts, (r) => r.mitigated));
  results.set("T1110.003", sumOf(spray, (r) => r.attempts, (r) => r.mitigated));
  const burstIps = new Set(burstRows.map((r) => r.ip));
  results.set("T1499", {
    ...sumOf(burstRows, (r) => r.n, (r) => r.mitigated), ips: burstIps.size,
  });
  const multiHost = triageRows.filter((r) => r.hosts >= 3 && r.threat > 0);
  results.set("T1595.001", sumOf(multiHost, (r) => r.events, (r) => r.mitigated));

  const cov = (coverage.results[0] ?? {}) as Record<string, number>;
  let signalFields: { accepted: string[]; refused: string[]; extended: boolean; checked: string | null } | null = null;
  try {
    const row = await db.prepare("SELECT last_ts, last_run FROM sync_state WHERE zone_id = ? AND kind = 'signals'").bind(zoneId).first<{ last_ts: string; last_run: string }>();
    if (row?.last_ts) signalFields = { ...JSON.parse(row.last_ts), checked: row.last_run };
  } catch { /* ainda não coletado com esta versão */ }
  const total = cov.total || 0;
  const sources = (sourceRows.results as any[]).map((r) => ({
    source: r.source || "(desconhecido)",
    label: SOURCE_PT[String(r.source || "").toLowerCase()] || r.source || "(desconhecido)",
    events: r.events, ips: r.ips, mitigated: r.mitigated, origin_2xx: r.origin_2xx,
  }));

  return {
    params: { hours, burst, windowMin, loginMin, allowlist: allowlist(env).length },
    pendingClassification: (pending.results[0] as any)?.n ?? 0,
    tactics: TACTICS,
    techniques: Object.keys(TECHNIQUES).map((id) => ({ ...TECHNIQUES[id], ...results.get(id)! })),
    signalFields,
    signalCoverage: { total, attack: cov.attack || 0, bot: cov.bot || 0, ja4: cov.ja4 || 0, ipClass: cov.ip_class || 0, leaked: cov.leaked || 0 },
    triage: triageRows,
    probes: probes.results,
    scanners: [...tools.values()].sort((a, b2) => b2.events - a.events),
    bruteForce: bruteRows,
    bursts: burstRows,
    payloadSamples: samples.results,
    attackScore: scoreRows.results,
    bots: botRows.results,
    ja4: ja4Rows.results,
    leaked: leakedRows.results,
    sources,
  };
}

// ===================================================================== Investigação de IP

const IP_RE = /^[0-9a-fA-F:.]{3,45}$/;

export async function ipReport(env: Env, ip: string, hours: number, allowed: string[] | null = null) {
  if (!IP_RE.test(ip)) throw new Error(tr("IP inválido"));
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
