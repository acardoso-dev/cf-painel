// Busca global: IP, ASN, caminho, host, regra, Ray ID, user-agent ou país em todas as zonas visíveis.
// Extraída da rota GET /api/search para ser reaproveitada também por POST /api/search/ask (pergunta em
// linguagem natural sobre o mesmo resultado, via IA — ver src/detect.ts aiChat).

import type { Env } from "./env";
import { canSeeZone } from "./authz";
import { guardReport } from "./usage";
import { tr } from "./i18n";

export interface SearchResult {
  q: string; hours: number;
  zones: { zone_id: string; zone: string; imported: boolean; n: number; ips: number; blocked: number; last_ts: string }[];
  events: { zone_id: string; zone: string; datetime: string; action: string; source: string; client_ip: string; client_asn: string; country: string; host: string; method: string; path: string; description: string; ray_name: string }[];
  incidents: { id: number; zone_id: string; zone: string; title: string; severity: string; status: string; last_seen: string }[];
  rules: { zone_id: string; zone: string; id: string; description: string | null; action: string | null; enabled: number; expression: string | null }[];
  dns: { zone_id: string; zone: string; type: string; name: string; content: string; proxied: number }[];
  trusted: { id: number; type: string; value: string; category: string; name: string | null; owner: string | null }[];
  total: number;
}

export async function globalSearch(env: Env, allowed: string[] | null, qRaw: string, hours: number): Promise<SearchResult> {
  const db = env.DB;
  const q = qRaw.trim().slice(0, 120);
  if (q.length < 2) return { q, hours, zones: [], events: [], incidents: [], rules: [], dns: [], trusted: [], total: 0 };
  const since = new Date(Date.now() - hours * 3600_000).toISOString();
  const like = `%${q.replace(/[\\%_]/g, (c) => "\\" + c)}%`;
  const asn = /^(as)?\d{1,10}$/i.test(q) ? q.replace(/^as/i, "") : null;
  const isIp = /^[0-9a-f:.]+$/i.test(q) && /[.:]/.test(q);
  const conds: string[] = [], args: (string | number)[] = [];
  if (isIp) { conds.push("e.client_ip = ?", "e.client_ip LIKE ? ESCAPE '\\'"); args.push(q, like); }
  if (asn) { conds.push("e.client_asn = ?"); args.push(asn); }
  if (!isIp) {
    for (const c of ["e.path", "e.query", "e.host", "e.user_agent", "e.description", "e.client_asn_desc"]) { conds.push(`${c} LIKE ? ESCAPE '\\'`); args.push(like); }
    conds.push("e.ray_name = ?", "e.rule_id = ?"); args.push(q, q);
    if (/^[a-z]{2}$/i.test(q)) { conds.push("e.country = ?"); args.push(q.toUpperCase()); }
  }
  // B4: zona entra na cláusula WHERE (não só no filtro pós-consulta) para que um usuário com escopo
  // restrito nunca force uma varredura completa das zonas que ele não pode ver.
  const zoneCond = allowed === null ? "" : allowed.length ? ` AND e.zone_id IN (${allowed.map(() => "?").join(",")})` : " AND 0";
  const zoneArgs = allowed === null ? [] : allowed;
  const where = `e.datetime >= ? AND (${conds.join(" OR ")})${zoneCond}`;
  await guardReport(env, db, allowed, hours, 2); // mesma cota de leitura do D1 usada pelos outros relatórios.
  const [byZone, recent, incs, rulesQ, dnsQ, trustedQ] = await db.batch([
    db.prepare(`SELECT e.zone_id, COUNT(*) AS n, COUNT(DISTINCT e.client_ip) AS ips, MAX(e.datetime) AS last_ts,
                       SUM(CASE WHEN e.action IN ('block','managed_challenge','challenge','js_challenge') THEN 1 ELSE 0 END) AS blocked
                  FROM security_events e WHERE ${where} GROUP BY e.zone_id ORDER BY n DESC`).bind(since, ...args, ...zoneArgs),
    db.prepare(`SELECT e.zone_id, e.datetime, e.action, e.source, e.client_ip, e.client_asn, e.country, e.host, e.method, e.path, e.description, e.ray_name
                  FROM security_events e WHERE ${where} ORDER BY e.datetime DESC LIMIT 60`).bind(since, ...args, ...zoneArgs),
    db.prepare(`SELECT i.id, i.zone_id, i.title, i.severity, i.status, i.last_seen FROM incidents i
                 WHERE (i.title LIKE ? ESCAPE '\\' OR i.corr_key LIKE ? ESCAPE '\\') ORDER BY i.last_seen DESC LIMIT 15`).bind(like, like),
    // Configuração coletada: regras do WAF, DNS e lista de confiáveis (o que o termo "toca" além dos eventos).
    db.prepare(`SELECT r.zone_id, r.id, r.description, r.action, r.enabled, substr(r.expression, 1, 160) AS expression FROM rules r
                 WHERE r.description LIKE ? ESCAPE '\\' OR r.expression LIKE ? ESCAPE '\\' OR r.id = ? LIMIT 15`).bind(like, like, q),
    db.prepare(`SELECT d.zone_id, d.type, d.name, d.content, d.proxied FROM dns_records d
                 WHERE d.name LIKE ? ESCAPE '\\' OR d.content LIKE ? ESCAPE '\\' OR d.comment LIKE ? ESCAPE '\\' LIMIT 15`).bind(like, like, like),
    db.prepare(`SELECT t.id, t.type, t.value, t.category, t.name, t.owner FROM trusted t
                 WHERE t.value LIKE ? ESCAPE '\\' OR t.name LIKE ? ESCAPE '\\' OR t.owner LIKE ? ESCAPE '\\' LIMIT 10`).bind(like, like, like),
  ]);
  const names = new Map((await db.prepare("SELECT id, name, status FROM zones").all<{ id: string; name: string; status: string }>()).results.map((z) => [z.id, z]));
  const ok = (r: { zone_id: string }) => canSeeZone(allowed, r.zone_id) && names.has(r.zone_id);
  const zones = (byZone.results as { zone_id: string; n: number; ips: number; last_ts: string; blocked: number }[]).filter(ok)
    .map((r) => ({ ...r, zone: names.get(r.zone_id)!.name, imported: names.get(r.zone_id)!.status === "imported" }));
  const events = (recent.results as { zone_id: string }[]).filter(ok).slice(0, 30).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name })) as SearchResult["events"];
  const incidents = (incs.results as { zone_id: string }[]).filter(ok).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name })) as SearchResult["incidents"];
  const rules = (rulesQ.results as { zone_id: string }[]).filter(ok).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name })) as SearchResult["rules"];
  const dns = (dnsQ.results as { zone_id: string }[]).filter(ok).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name })) as SearchResult["dns"];
  const trusted = (allowed === null ? trustedQ.results : []) as SearchResult["trusted"]; // a lista de confiáveis é global: só quem vê todas as zonas
  return { q, hours, zones, events, incidents, rules, dns, trusted, total: zones.reduce((a, z) => a + z.n, 0) };
}

/** Texto-base (sem PII explícita fora de IP/host já públicos no evento) para a IA responder perguntas
 * sobre um resultado de busca global. maskPii (em src/detect.ts) ainda mascara e-mails e o fim dos IPs. */
export function searchAiPrompt(r: SearchResult): string {
  if (!r.total && !r.events.length && !r.incidents.length && !r.rules.length && !r.dns.length) {
    return tr("Busca \"{0}\" (últimas {1} h): nenhum resultado em eventos, incidentes, regras ou DNS.", [r.q, r.hours]);
  }
  return [
    tr("Busca \"{0}\" nas últimas {1} h, em {2} zona(s), {3} eventos no total.", [r.q, r.hours, r.zones.length, r.total]),
    r.zones.length ? tr("Zonas: {0}", [r.zones.map((z) => `${z.zone} (${z.n} eventos, ${z.blocked} mitigados, última ${z.last_ts})`).slice(0, 8).join(" | ")]) : "",
    r.events.length ? tr("Eventos recentes: {0}", [r.events.slice(0, 15).map((e) => `${e.datetime} ${e.zone} ${e.action} ${e.client_ip} ${e.host}${e.path}`).join(" || ")]) : "",
    r.incidents.length ? tr("Incidentes: {0}", [r.incidents.map((i) => `#${i.id} ${i.zone} ${i.severity}/${i.status} "${i.title}"`).join(" | ")]) : "",
    r.rules.length ? tr("Regras do WAF que batem com o termo: {0}", [r.rules.map((x) => `${x.zone} ${x.action ?? "?"} ${x.enabled ? "ativa" : "inativa"} "${x.description ?? x.id}"`).join(" | ")]) : "",
    r.dns.length ? tr("DNS: {0}", [r.dns.map((d) => `${d.zone} ${d.type} ${d.name} → ${d.content}${d.proxied ? " (proxied)" : ""}`).join(" | ")]) : "",
    r.trusted.length ? tr("Inventário confiável: {0}", [r.trusted.map((t) => `${t.value} (${t.category})`).join(" | ")]) : "",
  ].filter(Boolean).join("\n");
}
