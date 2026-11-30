// "Alvos encontrados": quais caminhos do seu site foram de fato acertados por origens de ataque.
// Só lê security_events (já gravados): nenhuma tabela nova, nenhuma coleta extra e nenhum tráfego de usuário.
// Acerto = a ORIGEM respondeu 2xx a um caminho que não é de lista de scanner. Scan cego quase nunca faz isso.

import type { Env } from "./env";
import { FLAG } from "./hunting";
import { loadTrusted } from "./trusted";
import { findTrusted } from "../shared/trusted";

// Sinais de caminho/ferramenta genéricos de scanner (.env, traversal, webshell, login padrão...).
const GENERIC = FLAG.TRAVERSAL | FLAG.SENSITIVE | FLAG.SECRETS | FLAG.CLOUD_META | FLAG.WEBSHELL | FLAG.REMOTE_SVC | FLAG.FINGERPRINT | FLAG.LOGIN;
const TRIVIAL = "('/','/index.html','/index.php','/robots.txt','/favicon.ico','/sitemap.xml','/ads.txt','/.well-known/security.txt')";
const HIT = "(e.origin_status BETWEEN 200 AND 299)";
const SPECIFIC = `${HIT} AND (COALESCE(e.hunt_flags,0) & ${GENERIC}) = 0 AND e.path IS NOT NULL AND e.path NOT IN ${TRIVIAL}`;
const PROTECTED = "(e.origin_status IN (401,403))";

export async function targetsReport(env: Env, zoneId: string, hours: number) {
  const db = env.DB;
  const since = new Date(Date.now() - hours * 3600_000).toISOString();
  const trusted = await loadTrusted(env);
  // Exclui do SQL as origens confiáveis exatas (IP e ASN); faixas CIDR são filtradas na lista de IPs.
  const ips = trusted.filter((t) => t.type === "ip").map((t) => t.value).slice(0, 40);
  const asns = trusted.filter((t) => t.type === "asn").map((t) => t.value.replace(/^AS/i, "")).slice(0, 40);
  let ex = "";
  const exArgs: unknown[] = [];
  if (ips.length) { ex += ` AND COALESCE(e.client_ip,'') NOT IN (${ips.map(() => "?").join(",")})`; exArgs.push(...ips); }
  if (asns.length) { ex += ` AND COALESCE(e.client_asn,'') NOT IN (${asns.map(() => "?").join(",")})`; exArgs.push(...asns); }
  const W = `e.zone_id = ? AND e.datetime >= ? AND e.client_ip IS NOT NULL${ex}`;
  const A = [zoneId, since, ...exArgs];

  const [ipRows, pathRows, hostRows, tot] = await Promise.all([
    db.prepare(
      `SELECT e.client_ip AS ip, MAX(e.country) AS country, MAX(e.client_asn) AS asn, MAX(e.client_asn_desc) AS asn_desc,
              COUNT(*) AS attempts,
              TOTAL(CASE WHEN ${SPECIFIC} THEN 1 ELSE 0 END) AS hits,
              COUNT(DISTINCT CASE WHEN ${SPECIFIC} THEN e.host || e.path END) AS paths,
              COUNT(DISTINCT CASE WHEN ${SPECIFIC} THEN e.host END) AS hosts,
              TOTAL(CASE WHEN ${PROTECTED} THEN 1 ELSE 0 END) AS protected,
              MIN(CASE WHEN ${SPECIFIC} THEN e.datetime END) AS first_hit, MAX(e.datetime) AS last
       FROM security_events e WHERE ${W}
       GROUP BY e.client_ip HAVING hits > 0 ORDER BY paths DESC, hits DESC LIMIT 80`).bind(...A).all<any>(),
    db.prepare(
      `SELECT e.host, e.path, COUNT(*) AS hits, COUNT(DISTINCT e.client_ip) AS ips, MIN(e.datetime) AS first, MAX(e.datetime) AS last,
              GROUP_CONCAT(DISTINCT e.method) AS methods
       FROM security_events e WHERE ${W} AND ${SPECIFIC}
       GROUP BY e.host, e.path ORDER BY ips DESC, hits DESC LIMIT 60`).bind(...A).all<any>(),
    db.prepare(
      `SELECT e.host, COUNT(*) AS attempts, COUNT(DISTINCT e.client_ip) AS ips,
              TOTAL(CASE WHEN ${SPECIFIC} THEN 1 ELSE 0 END) AS hits,
              TOTAL(CASE WHEN ${PROTECTED} THEN 1 ELSE 0 END) AS protected,
              TOTAL(CASE WHEN e.origin_status IN (404,410) THEN 1 ELSE 0 END) AS misses
       FROM security_events e WHERE ${W} AND e.host IS NOT NULL
       GROUP BY e.host ORDER BY hits DESC, attempts DESC LIMIT 40`).bind(...A).all<any>(),
    db.prepare(`SELECT COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips FROM security_events e WHERE ${W}`).bind(...A).first<{ events: number; ips: number }>(),
  ]);

  const list = ipRows.results
    .filter((r) => !findTrusted(trusted, r.ip, r.asn))
    .slice(0, 50)
    .map((r) => ({
      ...r,
      rate: r.attempts ? r.hits / r.attempts : 0,
      level: r.paths >= 3 ? "Forte" : "Possível", // 3+ caminhos específicos distintos = conhece a estrutura do site
    }));
  return {
    hours,
    totals: { events: tot?.events ?? 0, ips: tot?.ips ?? 0, ipsWithHit: list.length, strong: list.filter((x) => x.level === "Forte").length, paths: pathRows.results.length },
    ips: list, paths: pathRows.results, hosts: hostRows.results,
  };
}
