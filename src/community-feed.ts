// Feeds de inteligência de ameaça (só leitura) alimentando a Watchlist de IOCs.
//
// Fontes, todas públicas e com atualização de verdade (não são snapshots estáticos):
//  - Spamhaus DROP/EDROP (https://www.spamhaus.org/drop/): faixas de IP sequestradas ou usadas por
//    operações profissionais de spam/crime. Grátis para qualquer uso, sem conta. Termos pedem no
//    máximo 1 download/hora (idealmente 1x/dia) e atribuição ao Spamhaus Project.
//  - Spamhaus ASN-DROP (https://www.spamhaus.org/drop/asndrop.json): ASNs maliciosos ou
//    sequestrados — mesmos termos da DROP.
//  - ThreatFox (abuse.ch, https://threatfox.abuse.ch/): IOCs de malware/C2 compartilhados pela
//    comunidade. Precisa de uma Auth-Key gratuita (criada em https://auth.abuse.ch/); sem a chave
//    (env.THREATFOX_API_KEY), essa parte do sync é pulada sem erro.
//
// Esses feeds somam milhares de entradas (hoje: ~1.850 faixas de IP + ~480 ASNs), e são genéricos —
// não mudam por zona nem por evento. Gravá-los no D1 (como IOCs normais, um por linha) fazia a
// checagem horária (runFeedIocChecks, mais abaixo) e a listagem da watchlist lerem milhares de linhas
// por execução, consumindo boa parte da cota diária de leitura do D1 sem precisar. Em vez disso, cada
// feed vira um JSON no R2 (bucket REPORTS, reaproveitado — nenhum bucket novo), e a checagem lê os
// eventos recentes UMA vez (consulta já indexada por zona+data) e compara em memória contra o JSON.
// Sem R2 configurado, os feeds continuam sincronizando (o download e o parse são o mesmo), só que o
// resultado não fica disponível para checagem — a tela de Saúde/IOCs mostra isso no status do feed.
//
// IOCs cadastrados manualmente (ou via CSV/STIX) continuam no D1 normalmente — ver src/soc.ts.
import type { Env } from "./env";
import { tr } from "./i18n";
import { notify } from "./alerts";
import { ip4 } from "./decoder";

const SPAMHAUS_DROP_URLS = ["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"];
const SPAMHAUS_ASN_URL = "https://www.spamhaus.org/drop/asndrop.json";
const THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/";
const THREATFOX_MIN_CONFIDENCE = 50;

export const FEED_LABELS: Record<string, string> = {
  "spamhaus-drop": "Spamhaus DROP",
  "spamhaus-asn": "Spamhaus ASN-DROP",
  threatfox: "ThreatFox (abuse.ch)",
};

const FEED_R2_KEYS: Record<string, string> = {
  "spamhaus-drop": "feeds/spamhaus-drop.json",
  "spamhaus-asn": "feeds/spamhaus-asn.json",
  threatfox: "feeds/threatfox.json",
};

const inList = (ids: string[]) => ids.map(() => "?").join(",") || "''";
/** SQLite aceita até 999 parâmetros por consulta; fatia listas grandes (ASN-DROP, ThreatFox) com folga. */
function chunks<T>(arr: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

// ---------------------------------------------------------------- parsing (puro, testável sem rede)
interface SpamhausDropRow { cidr: string; sblid: string; rir: string | null }
interface SpamhausAsnRow { asn: number; rir: string; domain: string; cc: string; asname: string }
interface ThreatFoxIoc { ip: string; malware: string; threatType: string; confidence: number }

/** Os arquivos são NDJSON (um objeto por linha); a DROP não tem linha de metadados, a ASN-DROP tem uma no final. */
function parseNdjson(text: string): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const line of text.split(/\r?\n/)) {
    const t = line.trim();
    if (!t) continue;
    try {
      const obj = JSON.parse(t);
      if (obj && typeof obj === "object") out.push(obj as Record<string, unknown>);
    } catch { /* linha inválida/parcial: ignora */ }
  }
  return out;
}

export function parseSpamhausDrop(text: string): SpamhausDropRow[] {
  return parseNdjson(text)
    .filter((o): o is { cidr: string; sblid: string; rir: string | null } => typeof o.cidr === "string")
    .map((o) => ({ cidr: o.cidr, sblid: String(o.sblid ?? ""), rir: (o.rir as string | null) ?? null }));
}

export function parseSpamhausAsn(text: string): SpamhausAsnRow[] {
  return parseNdjson(text)
    .filter((o): o is { asn: number; rir: string; domain: string; cc: string; asname: string } => typeof o.asn === "number")
    .map((o) => ({ asn: o.asn, rir: String(o.rir ?? ""), domain: String(o.domain ?? ""), cc: String(o.cc ?? ""), asname: String(o.asname ?? "") }));
}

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
  const [drop, asn, tf] = await Promise.all([readStatus(env, "spamhaus-drop"), readStatus(env, "spamhaus-asn"), readStatus(env, "threatfox")]);
  return { "spamhaus-drop": drop, "spamhaus-asn": asn, threatfox: tf, threatfoxConfigured: !!env.THREATFOX_API_KEY, r2Configured: !!env.REPORTS };
}

/**
 * Antes dessa mudança, cada feed virava IOCs normais no D1 (milhares de linhas). Se a conta ainda tem
 * essas linhas de uma sincronização anterior, remove — ficam só no R2 a partir de agora. Idempotente
 * (sem linhas, é um DELETE vazio); roda sempre no início de syncThreatFeeds.
 */
export async function purgeLegacyFeedIocs(env: Env) {
  const sources = Object.keys(FEED_LABELS);
  const ids = (await env.DB.prepare(`SELECT id FROM iocs WHERE source IN (${inList(sources)})`).bind(...sources).all<{ id: number }>()).results.map((r) => r.id);
  if (!ids.length) return;
  for (const c of chunks(ids, 400)) {
    await env.DB.batch([
      env.DB.prepare(`DELETE FROM ioc_hits WHERE ioc_id IN (${inList(c.map(String))})`).bind(...c),
      env.DB.prepare(`DELETE FROM iocs WHERE id IN (${inList(c.map(String))})`).bind(...c),
    ]);
  }
}

// ---------------------------------------------------------------- sync (rede + R2)
async function writeFeedR2(env: Env, kind: string, payload: unknown): Promise<boolean> {
  if (!env.REPORTS) return false;
  await env.REPORTS.put(FEED_R2_KEYS[kind], JSON.stringify(payload), { httpMetadata: { contentType: "application/json" } });
  return true;
}

async function syncSpamhausDrop(env: Env) {
  try {
    const rows: SpamhausDropRow[] = [];
    for (const url of SPAMHAUS_DROP_URLS) {
      const res = await fetch(url, { headers: { "User-Agent": "cf-painel/1.0 (leitura; ver README)" } });
      if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
      rows.push(...parseSpamhausDrop(await res.text()));
    }
    if (!rows.length) throw new Error(tr("A lista veio vazia ou num formato inesperado."));
    const items = rows.map((r) => ({ cidr: r.cidr, note: `Spamhaus DROP (${r.sblid}${r.rir ? `, ${r.rir}` : ""})` }));
    const saved = await writeFeedR2(env, "spamhaus-drop", items);
    await recordSync(env, "spamhaus-drop", true, saved ? null : tr("R2 (REPORTS) não configurado: feed baixado mas não fica disponível para checagem."), rows.length, saved ? rows.length : 0);
    return { ok: true as const, fetched: rows.length, added: saved ? rows.length : 0 };
  } catch (e) {
    const msg = (e as Error).message;
    await recordSync(env, "spamhaus-drop", false, msg);
    return { ok: false as const, error: msg };
  }
}

async function syncSpamhausAsn(env: Env) {
  try {
    const res = await fetch(SPAMHAUS_ASN_URL, { headers: { "User-Agent": "cf-painel/1.0 (leitura; ver README)" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const rows = parseSpamhausAsn(await res.text());
    if (!rows.length) throw new Error(tr("A lista veio vazia ou num formato inesperado."));
    const items = rows.map((r) => ({ asn: String(r.asn), note: `Spamhaus ASN-DROP: ${r.asname} (${r.cc}, ${r.rir})` }));
    const saved = await writeFeedR2(env, "spamhaus-asn", items);
    await recordSync(env, "spamhaus-asn", true, saved ? null : tr("R2 (REPORTS) não configurado: feed baixado mas não fica disponível para checagem."), rows.length, saved ? rows.length : 0);
    return { ok: true as const, fetched: rows.length, added: saved ? rows.length : 0 };
  } catch (e) {
    const msg = (e as Error).message;
    await recordSync(env, "spamhaus-asn", false, msg);
    return { ok: false as const, error: msg };
  }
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
  await purgeLegacyFeedIocs(env).catch((e) => console.error("purgeLegacyFeedIocs:", (e as Error).message));
  const [drop, asn, tf] = await Promise.all([syncSpamhausDrop(env), syncSpamhausAsn(env), syncThreatFox(env)]);
  return { "spamhaus-drop": drop, "spamhaus-asn": asn, threatfox: tf };
}

// ---------------------------------------------------------------- checagem (eventos x feeds, em memória)
interface FeedData {
  /** Faixas de IP (só IPv4 — o parse de IPv6 falha em ip4() e a entrada é ignorada), ordenadas por início, para busca binária. */
  cidrs: { lo: number; hi: number; note: string }[];
  asns: Map<string, string>;
  ips: Map<string, string>;
}

async function readFeedR2<T>(env: Env, kind: string): Promise<T[]> {
  if (!env.REPORTS) return [];
  const obj = await env.REPORTS.get(FEED_R2_KEYS[kind]).catch(() => null);
  if (!obj) return [];
  try { return JSON.parse(await obj.text()) as T[]; } catch { return []; }
}

async function loadFeedData(env: Env): Promise<FeedData> {
  const [dropRows, asnRows, tfRows] = await Promise.all([
    readFeedR2<{ cidr: string; note: string }>(env, "spamhaus-drop"),
    readFeedR2<{ asn: string; note: string }>(env, "spamhaus-asn"),
    readFeedR2<{ ip: string; note: string }>(env, "threatfox"),
  ]);
  return { cidrs: buildCidrIndex(dropRows), asns: new Map(asnRows.map((r) => [r.asn, r.note])), ips: new Map(tfRows.map((r) => [r.ip, r.note])) };
}

/**
 * Converte CIDRs em faixas numéricas [lo,hi] ordenadas por lo, para busca binária (findCidr). IPv6 (ou
 * entrada malformada) é ignorado — ip4() só entende IPv4. Assume faixas que não se sobrepõem (é como o
 * Spamhaus DROP publica); com sobreposição, um ip coberto só por uma faixa de lo menor pode não ser achado.
 */
export function buildCidrIndex(rows: { cidr: string; note: string }[]): FeedData["cidrs"] {
  const cidrs: FeedData["cidrs"] = [];
  for (const r of rows) {
    const [a, bits] = r.cidr.split("/");
    const n = ip4(a);
    if (n === null) continue;
    const b = bits === undefined ? 32 : Number(bits);
    if (!Number.isInteger(b) || b < 0 || b > 32) continue;
    const mask = b === 0 ? 0 : (0xffffffff << (32 - b)) >>> 0;
    const lo = (n & mask) >>> 0;
    cidrs.push({ lo, hi: (lo | (~mask >>> 0)) >>> 0, note: r.note });
  }
  return cidrs.sort((x, y) => x.lo - y.lo);
}

/** Busca binária: índice da última faixa com lo <= ip, ou -1. Chamador confirma hi >= ip. */
export function findCidr(cidrs: FeedData["cidrs"], ipNum: number): { note: string } | null {
  let lo = 0, hi = cidrs.length - 1, ans = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (cidrs[mid].lo <= ipNum) { ans = mid; lo = mid + 1; } else hi = mid - 1;
  }
  // A faixa achada (maior lo <= ip) é a única candidata, mas faixas não se sobrepõem aqui por fonte
  // única; confere hi para garantir que o ip realmente cai dentro dela.
  if (ans >= 0 && cidrs[ans].hi >= ipNum) return { note: cidrs[ans].note };
  return null;
}

/**
 * Cron (janela 30-39 min, 1x/hora): compara os eventos recentes de todas as zonas contra os três feeds,
 * carregados do R2 (loadFeedData) em vez de consultados um a um no D1 — por isso são só 3-4 consultas
 * aqui, não uma por IOC. zph monta o IN (?,?,...) de zone_id para usar o índice (zone_id, datetime).
 */
export async function runFeedIocChecks(env: Env) {
  const feed = await loadFeedData(env);
  if (!feed.cidrs.length && !feed.asns.size && !feed.ips.size) return 0;
  const key = "feed_ioc.last_check";
  const prev = (await env.DB.prepare("SELECT value FROM detect_state WHERE key = ?").bind(key).first<{ value: string }>())?.value
    ?? new Date(Date.now() - 3600_000).toISOString();
  const zs = (await env.DB.prepare("SELECT id FROM zones").all<{ id: string }>()).results.map((z) => z.id);
  if (!zs.length) return 0;
  const zph = inList(zs);
  const now = new Date().toISOString();
  const hits: { kind: string; value: string; note: string; n: number; host: string | null }[] = [];

  if (feed.asns.size) {
    const asnList = [...feed.asns.keys()];
    for (const c of chunks(asnList, 400)) {
      const rows = (await env.DB.prepare(
        `SELECT client_asn AS asn, COUNT(*) AS n, MAX(host) AS host FROM security_events
          WHERE zone_id IN (${zph}) AND datetime > ? AND client_asn IN (${inList(c)}) GROUP BY client_asn`,
      ).bind(...zs, prev, ...c).all<{ asn: string; n: number; host: string | null }>()).results;
      for (const r of rows) hits.push({ kind: "asn", value: r.asn, note: feed.asns.get(r.asn) ?? "", n: r.n, host: r.host });
    }
  }
  if (feed.ips.size) {
    const ipList = [...feed.ips.keys()];
    for (const c of chunks(ipList, 400)) {
      const rows = (await env.DB.prepare(
        `SELECT client_ip AS ip, COUNT(*) AS n, MAX(host) AS host FROM security_events
          WHERE zone_id IN (${zph}) AND datetime > ? AND client_ip IN (${inList(c)}) GROUP BY client_ip`,
      ).bind(...zs, prev, ...c).all<{ ip: string; n: number; host: string | null }>()).results;
      for (const r of rows) hits.push({ kind: "ip", value: r.ip, note: feed.ips.get(r.ip) ?? "", n: r.n, host: r.host });
    }
  }
  if (feed.cidrs.length) {
    // Só os IPs distintos vistos na janela — tipicamente dezenas, nunca milhares — e compara cada um
    // em memória (busca binária) contra as faixas do feed, sem um SELECT por faixa.
    const distinct = (await env.DB.prepare(
      `SELECT DISTINCT client_ip AS ip FROM security_events WHERE zone_id IN (${zph}) AND datetime > ? AND client_ip IS NOT NULL LIMIT 5000`,
    ).bind(...zs, prev).all<{ ip: string }>()).results;
    for (const { ip } of distinct) {
      const n = ip4(ip);
      if (n === null) continue;
      const m = findCidr(feed.cidrs, n);
      if (m) hits.push({ kind: "cidr", value: ip, note: m.note, n: 1, host: null });
    }
  }

  let sent = 0;
  for (const h of hits) {
    if (sent >= 5) break;
    await notify(env, { type: "incident", dedupe: `feedioc:${h.kind}:${h.value}:${now.slice(0, 13)}`, dedupeHours: 6,
      title: tr("IOC de feed de ameaça visto: {0}", [h.value.slice(0, 80)]),
      lines: [[tr("Tipo"), h.kind], [tr("Eventos"), String(h.n)], [tr("Host"), h.host || "—"], [tr("Nota"), h.note || "—"]] });
    sent++;
  }
  await env.DB.prepare("INSERT INTO detect_state (key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at").bind(key, now, now).run();
  return sent;
}
