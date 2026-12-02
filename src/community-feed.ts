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
// Nada disso toca no mecanismo de criação de regras do WAF (src/write.ts) — os IOCs só alimentam a
// Watchlist (src/soc.ts), com os mesmos hits/alertas/retro-hunt de qualquer outro IOC.
import type { Env } from "./env";
import { tr } from "./i18n";
import { addIocs } from "./soc";

const SPAMHAUS_DROP_URLS = ["https://www.spamhaus.org/drop/drop_v4.json", "https://www.spamhaus.org/drop/drop_v6.json"];
const SPAMHAUS_ASN_URL = "https://www.spamhaus.org/drop/asndrop.json";
const THREATFOX_API_URL = "https://threatfox-api.abuse.ch/api/v1/";
const THREATFOX_MIN_CONFIDENCE = 50;

export const FEED_LABELS: Record<string, string> = {
  "spamhaus-drop": "Spamhaus DROP",
  "spamhaus-asn": "Spamhaus ASN-DROP",
  threatfox: "ThreatFox (abuse.ch)",
};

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
  return { "spamhaus-drop": drop, "spamhaus-asn": asn, threatfox: tf, threatfoxConfigured: !!env.THREATFOX_API_KEY };
}

// ---------------------------------------------------------------- sync (rede + ingestão)
async function ingestBatches(env: Env, items: { type: string; value: string; note: string }[], source: string) {
  let added = 0, skipped = 0;
  for (let i = 0; i < items.length; i += 500) {
    const r = await addIocs(env, "threat-feed", items.slice(i, i + 500), source);
    added += r.added; skipped += r.skipped;
  }
  return { added, skipped };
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
    const items = rows.map((r) => ({ type: "ip", value: r.cidr, note: `Spamhaus DROP (${r.sblid}${r.rir ? `, ${r.rir}` : ""})` }));
    const { added } = await ingestBatches(env, items, "spamhaus-drop");
    await recordSync(env, "spamhaus-drop", true, null, rows.length, added);
    return { ok: true as const, fetched: rows.length, added };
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
    const items = rows.map((r) => ({ type: "asn", value: String(r.asn), note: `Spamhaus ASN-DROP: ${r.asname} (${r.cc}, ${r.rir})` }));
    const { added } = await ingestBatches(env, items, "spamhaus-asn");
    await recordSync(env, "spamhaus-asn", true, null, rows.length, added);
    return { ok: true as const, fetched: rows.length, added };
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
    const items = iocs.map((r) => ({ type: "ip", value: r.ip, note: `ThreatFox: ${r.malware} (${r.threatType}, confiança ${r.confidence})` }));
    const { added } = await ingestBatches(env, items, "threatfox");
    await recordSync(env, "threatfox", true, null, iocs.length, added);
    return { ok: true as const, fetched: iocs.length, added };
  } catch (e) {
    const msg = (e as Error).message;
    await recordSync(env, "threatfox", false, msg);
    return { ok: false as const, error: msg };
  }
}

export async function syncThreatFeeds(env: Env) {
  const [drop, asn, tf] = await Promise.all([syncSpamhausDrop(env), syncSpamhausAsn(env), syncThreatFox(env)]);
  return { "spamhaus-drop": drop, "spamhaus-asn": asn, threatfox: tf };
}
