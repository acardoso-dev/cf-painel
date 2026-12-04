// Feed de inteligência de ameaça (só leitura) alimentando a Watchlist de IOCs.
//
// Fonte: ThreatFox (abuse.ch, https://threatfox.abuse.ch/) — IOCs de malware/C2 compartilhados pela
// comunidade. Precisa de uma Auth-Key gratuita (criada em https://auth.abuse.ch/); sem a chave
// (env.THREATFOX_API_KEY), o sync é pulado sem erro.
//
// O feed soma centenas/milhares de IPs e é genérico — não muda por zona nem por evento. Gravá-lo no D1
// (como IOCs normais, um por linha) faria a checagem horária (runFeedIocChecks, mais abaixo) e a
// listagem da watchlist lerem muitas linhas por execução, consumindo cota de leitura do D1 à toa. Em
// vez disso, o feed vira um JSON no R2 (bucket REPORTS, reaproveitado — nenhum bucket novo), e a
// checagem lê os eventos recentes UMA vez (consulta já indexada por zona+data) e compara em memória
// contra o JSON. Sem R2 configurado, o feed continua sincronizando (o download e o parse são os
// mesmos), só que o resultado não fica disponível para checagem — a tela de Saúde/IOCs mostra isso no
// status do feed.
//
// Antes, este arquivo também sincronizava o Spamhaus DROP/ASN-DROP (faixas de IP e ASNs maliciosos).
// Foi removido a pedido — só o ThreatFox continua ativo.
//
// IOCs cadastrados manualmente (ou via CSV/STIX) continuam no D1 normalmente — ver src/soc.ts.
import type { Env } from "./env";
import { tr } from "./i18n";
import { notify, zoneLink } from "./alerts";

const THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/";
const THREATFOX_MIN_CONFIDENCE = 50;

export const FEED_LABELS: Record<string, string> = {
  threatfox: "ThreatFox (abuse.ch)",
};

const FEED_R2_KEYS: Record<string, string> = {
  threatfox: "feeds/threatfox.json",
};

// Fontes que já existiram em versões anteriores (Spamhaus DROP/ASN-DROP) e podem ter deixado IOCs no
// D1 de sincronizações antigas. Mantido à parte de FEED_LABELS (que só lista os feeds ativos) pra
// purgeLegacyFeedIocs continuar limpando esse resíduo mesmo depois de o feed ser desativado.
const LEGACY_D1_SOURCES = ["spamhaus-drop", "spamhaus-asn", "threatfox"];

const inList = (ids: string[]) => ids.map(() => "?").join(",") || "''";
/** SQLite aceita até 999 parâmetros por consulta; fatia listas grandes (ThreatFox) com folga. */
function chunks<T>(arr: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

// ---------------------------------------------------------------- parsing (puro, testável sem rede)
interface ThreatFoxIoc { ip: string; malware: string; threatType: string; confidence: number }

/** "ip:port" (v4) ou "[::1]:port" (v6) -> só o IP. */
function stripPort(iocValue: string): string {
  const m = iocValue.match(/^\[(.+)\]:\d+$/);
  if (m) return m[1];
  const i = iocValue.lastIndexOf(":");
  if (i > 0 && /^\d+$/.test(iocValue.slice(i + 1))) return iocValue.slice(0, i);
  return iocValue;
}

export function parseThreatFoxIps(data: unknown[]): ThreatFoxIoc[] {
  const out: ThreatFoxIoc[] = [];
  for (const row of data) {
    const r = row as Record<string, unknown>;
    if (r.ioc_type !== "ip:port" || typeof r.ioc !== "string") continue;
    const confidence = Number(r.confidence_level ?? 0);
    if (confidence < THREATFOX_MIN_CONFIDENCE) continue;
    out.push({ ip: stripPort(r.ioc), malware: String(r.malware_printable ?? r.malware ?? "?"), threatType: String(r.threat_type ?? "?"), confidence });
  }
  return out;
}

// ---------------------------------------------------------------- status (sync_state, zone_id='global')
async function recordSync(env: Env, kind: string, ok: boolean, error: string | null, fetched = 0, added = 0) {
  await env.DB.prepare(
    `INSERT INTO sync_state (zone_id, kind, last_ts, last_run, last_error) VALUES ('global', ?, ?, ?, ?)
     ON CONFLICT(zone_id, kind) DO UPDATE SET last_ts = excluded.last_ts, last_run = excluded.last_run, last_error = excluded.last_error`,
  ).bind(`feed_${kind}`, ok ? JSON.stringify({ fetched, added }) : null, new Date().toISOString(), error).run();
}

async function readStatus(env: Env, kind: string) {
  const row = await env.DB.prepare("SELECT last_ts, last_run, last_error FROM sync_state WHERE zone_id = 'global' AND kind = ?")
    .bind(`feed_${kind}`).first<{ last_ts: string | null; last_run: string; last_error: string | null }>();
  if (!row) return { synced: false as const, label: FEED_LABELS[kind] };
  const info = row.last_ts ? (JSON.parse(row.last_ts) as { fetched: number; added: number }) : null;
  return { synced: true as const, label: FEED_LABELS[kind], lastRun: row.last_run, lastError: row.last_error, fetched: info?.fetched ?? 0, added: info?.added ?? 0 };
}

export async function threatFeedsStatus(env: Env) {
  const threatfox = await readStatus(env, "threatfox");
  return { threatfox, threatfoxConfigured: !!env.THREATFOX_API_KEY, r2Configured: !!env.REPORTS };
}

/**
 * Versões anteriores gravavam cada feed como IOCs normais no D1 (milhares de linhas, incluindo o
 * Spamhaus DROP/ASN-DROP que foi removido). Se a conta ainda tem essas linhas de uma sincronização
 * antiga, remove — os feeds ativos ficam só no R2 a partir de agora. Idempotente (sem linhas, é um
 * DELETE vazio); roda sempre no início de syncThreatFeeds.
 */
export async function purgeLegacyFeedIocs(env: Env): Promise<number> {
  const sources = LEGACY_D1_SOURCES;
  const ids = (await env.DB.prepare(`SELECT id FROM iocs WHERE source IN (${inList(sources)})`).bind(...sources).all<{ id: number }>()).results.map((r) => r.id);
  if (!ids.length) return 0;
  for (const c of chunks(ids, 400)) {
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM ioc_hits WHERE ioc_id IN (${inList(c.map(String))})`).bind(...c),
      env.DB.prepare(`DELETE FROM iocs WHERE id IN (${inList(c.map(String))})`).bind(...c),
    ]);
  }
  return ids.length;
}

// ---------------------------------------------------------------- sync (rede + R2)
async function writeFeedR2(env: Env, kind: string, payload: unknown): Promise<boolean> {
  if (!env.REPORTS) return false;
  await env.REPORTS.put(FEED_R2_KEYS[kind], JSON.stringify(payload), { httpMetadata: { contentType: "application/json" } });
  return true;
}

async function syncThreatFox(env: Env) {
  if (!env.THREATFOX_API_KEY) return { ok: false as const, error: tr("THREATFOX_API_KEY não configurada (crie uma Auth-Key grátis em auth.abuse.ch)."), skipped: true as const };
  try {
    const res = await fetch(THREATFOX_API_URL, {
      method: "POST",
      headers: { "Auth-Key": env.THREATFOX_API_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ query: "get_iocs", days: 1 }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const body = (await res.json()) as { query_status: string; data?: unknown[] };
    if (body.query_status !== "ok") throw new Error(`query_status: ${body.query_status}`);
    const iocs = parseThreatFoxIps(body.data ?? []);
    const items = iocs.map((r) => ({ ip: r.ip, note: `ThreatFox: ${r.malware} (${r.threatType}, confiança ${r.confidence})` }));
    const saved = await writeFeedR2(env, "threatfox", items);
    await recordSync(env, "threatfox", true, saved ? null : tr("R2 (REPORTS) não configurado: feed baixado mas não fica disponível para checagem."), iocs.length, saved ? iocs.length : 0);
    return { ok: true as const, fetched: iocs.length, added: saved ? iocs.length : 0 };
  } catch (e) {
    const msg = (e as Error).message;
    await recordSync(env, "threatfox", false, msg);
    return { ok: false as const, error: msg };
  }
}

export async function syncThreatFeeds(env: Env) {
  // Resultado do purge exposto na resposta (não só no console) pra dar pra conferir pelo navegador se
  // os IOCs legados (ex.: do antigo Spamhaus DROP/ASN-DROP) realmente saíram do D1, sem precisar de
  // wrangler tail.
  let purged: { count: number; error?: string } = { count: 0 };
  try { purged = { count: await purgeLegacyFeedIocs(env) }; } catch (e) { purged = { count: 0, error: (e as Error).message }; console.error("purgeLegacyFeedIocs:", purged.error); }
  const tf = await syncThreatFox(env);
  return { threatfox: tf, purged };
}

// ---------------------------------------------------------------- checagem (eventos x feed, em memória)
async function readFeedR2<T>(env: Env, kind: string): Promise<T[]> {
  if (!env.REPORTS) return [];
  const obj = await env.REPORTS.get(FEED_R2_KEYS[kind]).catch(() => null);
  if (!obj) return [];
  try { return JSON.parse(await obj.text()) as T[]; } catch { return []; }
}

async function loadFeedIps(env: Env): Promise<Map<string, string>> {
  const rows = await readFeedR2<{ ip: string; note: string }>(env, "threatfox");
  return new Map(rows.map((r) => [r.ip, r.note]));
}

/**
 * Cron (janela 30-39 min, 1x/hora): compara os eventos recentes de todas as zonas contra o feed,
 * carregado do R2 (loadFeedIps) em vez de consultado IOC a IOC no D1 — por isso é só 1-2 consultas (em
 * lotes de até 400 IPs) aqui, não uma por IOC. zph monta o IN (?,?,...) de zone_id para usar o índice
 * (zone_id, datetime).
 */
export async function runFeedIocChecks(env: Env) {
  const ips = await loadFeedIps(env);
  if (!ips.size) return 0;
  const key = "feed_ioc.last_check";
  const prev = (await env.DB.prepare("SELECT value FROM detect_state WHERE key = ?").bind(key).first<{ value: string }>())?.value
    ?? new Date(Date.now() - 3600_000).toISOString();
  const zoneRows = (await env.DB.prepare("SELECT id, name FROM zones").all<{ id: string; name: string }>()).results;
  const zs = zoneRows.map((z) => z.id);
  if (!zs.length) return 0;
  const zoneNameOf = new Map(zoneRows.map((z) => [z.id, z.name]));
  const zph = inList(zs);
  const now = new Date().toISOString();
  const hits: { value: string; note: string; n: number; host: string | null; byZone: { zone_id: string; n: number }[] }[] = [];

  const ipList = [...ips.keys()];
  for (const c of chunks(ipList, 400)) {
    // zone_id no GROUP BY (mesmo WHERE/índice de antes) pra saber onde cada IP do feed bateu, e linkar
    // direto pra zona mais afetada — ver o mesmo padrão em runIocChecks (soc.ts).
    const rows = (await env.DB.prepare(
      `SELECT client_ip AS ip, zone_id, COUNT(*) AS n, MAX(host) AS host FROM security_events
        WHERE zone_id IN (${zph}) AND datetime > ? AND client_ip IN (${inList(c)}) GROUP BY client_ip, zone_id`,
    ).bind(...zs, prev, ...c).all<{ ip: string; zone_id: string; n: number; host: string | null }>()).results;
    const byIp = new Map<string, { n: number; host: string | null; byZone: { zone_id: string; n: number }[] }>();
    for (const r of rows) {
      const o = byIp.get(r.ip) ?? { n: 0, host: null, byZone: [] };
      o.n += r.n; o.host = o.host || r.host; o.byZone.push({ zone_id: r.zone_id, n: r.n });
      byIp.set(r.ip, o);
    }
    for (const [ip, o] of byIp) hits.push({ value: ip, note: ips.get(ip) ?? "", n: o.n, host: o.host, byZone: o.byZone.sort((a, b) => b.n - a.n) });
  }

  let sent = 0;
  for (const h of hits) {
    if (sent >= 5) break;
    const top = h.byZone[0];
    const topZoneName = top ? zoneNameOf.get(top.zone_id) || "" : "";
    const breakdown = h.byZone.slice(0, 5).map((z) => `${zoneNameOf.get(z.zone_id) || z.zone_id}: ${z.n}`).join(", ");
    await notify(env, { type: "incident", dedupe: `feedioc:${h.value}:${now.slice(0, 13)}`, dedupeHours: 6,
      title: tr("IOC de feed de ameaça visto: {0}", [h.value.slice(0, 80)]),
      lines: [[tr("Eventos"), String(h.n)], [tr("Zonas"), breakdown || "—"], [tr("Zona mais afetada"), topZoneName || "—"],
        [tr("Host"), h.host || "—"], [tr("Nota"), h.note || "—"]],
      url: zoneLink(topZoneName, "soc"), linkLabel: tr("Ver no SOC e detecção") });
    sent++;
  }
  await env.DB.prepare("INSERT INTO detect_state (key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at").bind(key, now, now).run();
  return sent;
}
