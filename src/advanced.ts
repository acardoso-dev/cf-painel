// Recursos avançados (Business / Enterprise / Bot Management) que se ativam sozinhos por zona.
//
// Como funciona: para cada recurso, uma consulta mínima de teste (limit 1) ao dataset
// httpRequestsAdaptiveGroups pedindo a dimensão daquele recurso. Se a zona tem o recurso
// contratado, a consulta funciona e a seção é liberada; se não, a seção mostra o requisito.
// O resultado fica guardado por 24 h em sync_state (kind 'capabilities') para não repetir testes.

import type { Env } from "./env";
import { nowIso } from "./env";
import { graphql } from "./cf";
import { tr } from "./i18n";

export interface Capability {
  id: string;
  label: string;
  field: string;
  requires: string;
  available: boolean;
  reason?: string;
}

const DEFS: Omit<Capability, "available" | "reason">[] = [
  { id: "attackScore", label: tr("WAF Attack Score (geral)"), field: "wafAttackScore", requires: "WAF Attack Score — planos Business ou Enterprise" },
  { id: "attackClass", label: tr("Classe do Attack Score"), field: "wafAttackScoreClass", requires: "WAF Attack Score — planos Business ou Enterprise" },
  { id: "sqli", label: tr("Attack Score SQLi"), field: "wafSqliAttackScore", requires: "WAF Attack Score — Enterprise" },
  { id: "xss", label: tr("Attack Score XSS"), field: "wafXssAttackScore", requires: "WAF Attack Score — Enterprise" },
  { id: "rce", label: tr("Attack Score RCE"), field: "wafRceAttackScore", requires: "WAF Attack Score — Enterprise" },
  { id: "botScore", label: tr("Bot Score"), field: "botScore", requires: "Bot Management (Enterprise)" },
  { id: "botSrc", label: tr("Origem do Bot Score"), field: "botScoreSrcName", requires: "Bot Management (Enterprise)" },
  { id: "verifiedBot", label: tr("Categoria de bot verificado"), field: "verifiedBotCategory", requires: "Bot Management (Enterprise)" },
  { id: "ja4", label: tr("Fingerprint JA4"), field: "ja4", requires: "Bot Management (Enterprise)" },
  { id: "ja3", label: tr("Fingerprint JA3"), field: "ja3Hash", requires: "Bot Management (Enterprise)" },
  { id: "leaked", label: tr("Credenciais vazadas"), field: "leakedCredentialCheckResult", requires: tr("Detecção de credenciais vazadas ativada na zona") },
  { id: "ipClass", label: tr("Classe do IP (tor, scanner, monitoramento…)"), field: "clientIPClass", requires: tr("Disponível conforme o plano") },
];

const window1h = () => {
  const to = new Date(Date.now() - 60_000);
  return { datetime_geq: new Date(to.getTime() - 3600_000).toISOString(), datetime_leq: to.toISOString() };
};

const Q = (body: string) =>
  `query($z: string, $f: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject) { viewer { zones(filter: { zoneTag: $z }) { ${body} } } }`;

async function probe(env: Env, zoneId: string, field: string): Promise<{ ok: boolean; reason?: string }> {
  try {
    await graphql<any>(env, Q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: 1) { count dimensions { ${field} } }`),
      { z: zoneId, f: window1h() });
    return { ok: true };
  } catch (e) {
    return { ok: false, reason: (e as Error).message.replace(/^GraphQL:\s*/, "").slice(0, 200) };
  }
}

/** Detecta (ou lê do cache de 24 h) quais recursos avançados a zona tem. */
export async function capabilities(env: Env, zoneId: string, force = false): Promise<{ checkedAt: string; items: Capability[] }> {
  const db = env.DB;
  if (!force) {
    const row = await db.prepare("SELECT last_ts, last_run FROM sync_state WHERE zone_id = ? AND kind = 'capabilities'")
      .bind(zoneId).first<{ last_ts: string; last_run: string }>();
    if (row?.last_ts && Date.now() - Date.parse(row.last_run) < 86400_000) {
      try { return { checkedAt: row.last_run, items: JSON.parse(row.last_ts) }; } catch { /* refaz */ }
    }
  }
  // Atalho: se a dimensão "pai" não existir, as derivadas também não (economiza subrequests).
  const items: Capability[] = [];
  const parentOf: Record<string, string> = { attackClass: "attackScore", sqli: "attackScore", xss: "attackScore", rce: "attackScore", botSrc: "botScore", verifiedBot: "botScore", ja3: "ja4" };
  const result = new Map<string, { ok: boolean; reason?: string }>();
  for (const d of DEFS) {
    const parent = parentOf[d.id];
    if (parent && result.get(parent) && !result.get(parent)!.ok && d.id !== "ja3") {
      result.set(d.id, { ok: false, reason: tr("requisito ausente (mesmo recurso do item principal)") });
    } else {
      result.set(d.id, await probe(env, zoneId, d.field));
    }
    const r = result.get(d.id)!;
    items.push({ ...d, available: r.ok, reason: r.reason });
  }
  const now = nowIso();
  // Falhas transitórias (rede, limite de taxa, orçamento, token) não podem marcar o recurso como "não contratado" por 24 h.
  const transient = items.some((i) => !i.available && /rate|budget|or[çc]amento|network|timeout|try again|429|503|401|403|authentication|token/i.test(i.reason || ""));
  if (transient) return { checkedAt: now, items };
  await db.prepare(
    `INSERT INTO sync_state (zone_id, kind, last_ts, last_run, last_error) VALUES (?, 'capabilities', ?, ?, NULL)
     ON CONFLICT(zone_id, kind) DO UPDATE SET last_ts = excluded.last_ts, last_run = excluded.last_run`,
  ).bind(zoneId, JSON.stringify(items), now).run();
  return { checkedAt: now, items };
}

interface Section<T> { ok: boolean; data?: T; error?: string; skipped?: string }

async function run<T>(cap: Capability | undefined, fn: () => Promise<T>): Promise<Section<T>> {
  if (!cap?.available) return { ok: false, skipped: cap?.requires ?? tr("indisponível") };
  try { return { ok: true, data: await fn() }; }
  catch (e) { return { ok: false, error: (e as Error).message }; }
}

const bucketScore = (s: number) => (s <= 0 ? tr("Sem pontuação") : s <= 20 ? "1–20 Ataque" : s <= 50 ? tr("21–50 Provável ataque") : s <= 80 ? "51–80 Provavelmente limpo" : s <= 99 ? "81–99 Limpo" : tr("100 Não pontuado"));
const bucketBot = (s: number) => (s <= 0 ? tr("Sem pontuação") : s === 1 ? "1 Automatizado" : s < 30 ? "2–29 Provavelmente automatizado" : s < 100 ? "30–99 Provavelmente humano" : tr("Verificado/sem pontuação"));

/** Relatório avançado: só roda as seções que a zona tem. */
export async function advancedReport(env: Env, zoneId: string, hours: number, force = false) {
  const caps = await capabilities(env, zoneId, force);
  const c = (id: string) => caps.items.find((x) => x.id === id);

  // Janela limitada pelo dataset (o mesmo ajuste da aba de tráfego).
  let maxDuration = 86400, notOlderThan = 86400 * 3;
  try {
    const d = await graphql<any>(env, `query($z: string) { viewer { zones(filter: { zoneTag: $z }) { settings {
      httpRequestsAdaptiveGroups { maxDuration notOlderThan } } } } }`, { z: zoneId });
    const s = d?.viewer?.zones?.[0]?.settings?.httpRequestsAdaptiveGroups;
    if (s) { maxDuration = Number(s.maxDuration) || maxDuration; notOlderThan = Number(s.notOlderThan) || notOlderThan; }
  } catch { /* padrão */ }
  const eff = Math.min(hours * 3600, maxDuration, notOlderThan - 300);
  const to = new Date(Date.now() - 60_000);
  const f = { datetime_geq: new Date(to.getTime() - eff * 1000).toISOString(), datetime_leq: to.toISOString() };
  const q = (body: string, filter: Record<string, unknown> = {}) =>
    graphql<any>(env, Q(body), { z: zoneId, f: { ...f, ...filter } }).then((d) => d?.viewer?.zones?.[0]?.g ?? []);
  const grouped = async (field: string, limit = 200, filter: Record<string, unknown> = {}) =>
    (await q(`g: httpRequestsAdaptiveGroups(filter: $f, limit: ${limit}, orderBy: [count_DESC]) { count dimensions { ${field} } }`, filter))
      .map((r: any) => ({ key: r.dimensions[field], n: r.count }));
  const histogram = async (field: string, bucket: (n: number) => string) => {
    const acc = new Map<string, number>();
    for (const r of await grouped(field, 200)) acc.set(bucket(Number(r.key)), (acc.get(bucket(Number(r.key))) || 0) + r.n);
    return [...acc.entries()].map(([key, n]) => ({ key, n })).sort((a, b) => a.key.localeCompare(b.key));
  };

  const [attackHist, attackGap, sqli, xss, rce, botHist, botHosts, botSrc, verified, ja4, ja3, leaked, ipClass] = await Promise.all([
    run(c("attackScore"), () => histogram("wafAttackScore", bucketScore)),
    // Lacuna de cobertura: score de ataque (≤ 20) que a borda respondeu com sucesso (< 400).
    run(c("attackScore"), async () => (await q(
      `g: httpRequestsAdaptiveGroups(filter: $f, limit: 30, orderBy: [count_DESC]) { count dimensions { clientRequestHTTPHost clientRequestPath edgeResponseStatus } }`,
      { wafAttackScore_leq: 20, wafAttackScore_geq: 1, edgeResponseStatus_lt: 400 },
    )).map((r: any) => ({ host: r.dimensions.clientRequestHTTPHost, path: r.dimensions.clientRequestPath, status: r.dimensions.edgeResponseStatus, n: r.count }))),
    run(c("sqli"), () => histogram("wafSqliAttackScore", bucketScore)),
    run(c("xss"), () => histogram("wafXssAttackScore", bucketScore)),
    run(c("rce"), () => histogram("wafRceAttackScore", bucketScore)),
    run(c("botScore"), () => histogram("botScore", bucketBot)),
    run(c("botScore"), async () => (await q(
      `g: httpRequestsAdaptiveGroups(filter: $f, limit: 15, orderBy: [count_DESC]) { count dimensions { clientRequestHTTPHost } }`,
      { botScore_leq: 29, botScore_geq: 1 },
    )).map((r: any) => ({ key: r.dimensions.clientRequestHTTPHost, n: r.count }))),
    run(c("botSrc"), () => grouped("botScoreSrcName", 20)),
    run(c("verifiedBot"), () => grouped("verifiedBotCategory", 20)),
    run(c("ja4"), () => grouped("ja4", 15)),
    run(c("ja3"), () => grouped("ja3Hash", 15)),
    run(c("leaked"), () => grouped("leakedCredentialCheckResult", 10)),
    run(c("ipClass"), () => grouped("clientIPClass", 15)),
  ]);

  return {
    window: { requestedHours: hours, effectiveHours: Math.round((eff / 3600) * 10) / 10 },
    capabilities: caps,
    sections: { attackHist, attackGap, sqli, xss, rce, botHist, botHosts, botSrc, verified, ja4, ja3, leaked, ipClass },
  };
}
