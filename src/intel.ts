// Enriquecimento de IP e ASN com a API da Cloudflare:
//  - Intel (por conta): tipo de risco, ASN e país do IP; descrição do ASN.
//  - Radar (público): entidade do IP/ASN, organização, país, usuários estimados.
// Cada fonte falha sozinha (plano, permissão ou limite) sem derrubar a outra. Resultado em cache no D1 por 24 h.

import type { Env } from "./env";
import { getOne, cfFetchJson } from "./cf";
import { tr } from "./i18n";

const TTL_MS = 24 * 3600_000;
const ERR_TTL_MS = 10 * 60_000; // quando as duas fontes falham, tenta de novo em 10 min

export interface IntelIp {
  ip: string;
  intel: null | { asn: number | null; asnName: string | null; country: string | null; type: string | null; risks: { id: number; name: string; category: number | null }[] };
  radar: null | { asn: number | null; asnName: string | null; orgName: string | null; country: string | null; countryName: string | null };
  errors: { intel?: string; radar?: string };
  fetchedAt: string;
  cached: boolean;
}

export interface IntelAsn {
  asn: number;
  intel: null | { description: string | null; country: string | null; type: string | null };
  radar: null | { name: string | null; orgName: string | null; country: string | null; countryName: string | null; website: string | null; aka: string | null; estimatedUsers: number | null };
  errors: { intel?: string; radar?: string };
  fetchedAt: string;
  cached: boolean;
}

const V4 = /^(\d{1,3})(\.\d{1,3}){3}$/;
const V6 = /^[0-9a-fA-F:.]{2,45}$/;

function badRequest(msg: string): never { throw Object.assign(new Error(msg), { status: 400 }); }

export function cleanIpParam(raw: string): { ip: string; v6: boolean } {
  const ip = raw.trim();
  if (V4.test(ip) && ip.split(".").every((n) => +n <= 255)) return { ip, v6: false };
  if (ip.includes(":") && V6.test(ip)) return { ip: ip.toLowerCase(), v6: true };
  return badRequest(tr("IP inválido."));
}

export function cleanAsnParam(raw: string): number {
  const n = Number(raw.replace(/^AS/i, ""));
  if (!Number.isInteger(n) || n < 1 || n > 4_294_967_295) badRequest(tr("ASN inválido."));
  return n;
}

let accountCache: { id: string; at: number } | null = null;
async function accountId(env: Env): Promise<string> {
  if (accountCache && Date.now() - accountCache.at < 3600_000) return accountCache.id;
  const z = await getOne<any[]>(env, "/zones?per_page=1");
  const id = z?.[0]?.account?.id;
  if (!id) throw new Error(tr("Não foi possível descobrir o ID da conta a partir das zonas."));
  accountCache = { id, at: Date.now() };
  return id;
}

const msg = (e: unknown) => {
  const m = e instanceof Error ? e.message : String(e);
  if (/\b(401|403)\b|Authentication|permission/i.test(m)) return tr("Sem permissão no token para esta consulta.");
  if (/\b429\b/.test(m)) return tr("Limite da API atingido; tente de novo em instantes.");
  return m.slice(0, 200);
};

async function readCache<T>(env: Env, kind: string, key: string): Promise<(T & { fetchedAt: string }) | null> {
  const r = await env.DB.prepare("SELECT data, fetched_at FROM intel_cache WHERE kind = ? AND key = ?").bind(kind, key).first<{ data: string; fetched_at: string }>();
  if (!r) return null;
  const d = JSON.parse(r.data) as T & { errors: Record<string, string> };
  const allFailed = Object.keys(d.errors ?? {}).length >= 2;
  const age = Date.now() - new Date(r.fetched_at).getTime();
  if (age > (allFailed ? ERR_TTL_MS : TTL_MS)) return null;
  return { ...d, fetchedAt: r.fetched_at };
}

async function writeCache(env: Env, kind: string, key: string, data: object, fetchedAt: string) {
  await env.DB.prepare("INSERT INTO intel_cache (kind, key, data, fetched_at) VALUES (?,?,?,?) ON CONFLICT(kind, key) DO UPDATE SET data=excluded.data, fetched_at=excluded.fetched_at")
    .bind(kind, key, JSON.stringify(data), fetchedAt).run();
}

export async function intelIp(env: Env, rawIp: string, refresh = false): Promise<IntelIp> {
  const { ip, v6 } = cleanIpParam(rawIp);
  if (!refresh) {
    const hit = await readCache<IntelIp>(env, "ip", ip);
    if (hit) return { ...hit, cached: true };
  }
  const errors: IntelIp["errors"] = {};

  const intelP = (async (): Promise<IntelIp["intel"]> => {
    const acc = await accountId(env);
    const r = await cfFetchJson<{ result: any[] }>(env, `/accounts/${acc}/intel/ip?${v6 ? "ipv6" : "ipv4"}=${encodeURIComponent(ip)}`);
    const x = r.result?.[0];
    if (!x) return null;
    return {
      asn: x.belongs_to_ref?.id ? Number(String(x.belongs_to_ref.id).replace(/^AS/i, "")) || null : null,
      asnName: x.belongs_to_ref?.description ?? null,
      country: x.belongs_to_ref?.country ?? null,
      type: x.belongs_to_ref?.type ?? null,
      risks: (x.risk_types ?? []).map((t: any) => ({ id: t.id, name: t.name, category: t.super_category_id ?? null })),
    };
  })().catch((e) => { errors.intel = msg(e); return null; });

  const radarP = (async (): Promise<IntelIp["radar"]> => {
    const r = await cfFetchJson<{ result: { ip?: any } }>(env, `/radar/entities/ip?ip=${encodeURIComponent(ip)}`);
    const x = r.result?.ip;
    if (!x) return null;
    return { asn: x.asn ? Number(x.asn) : null, asnName: x.asnName ?? null, orgName: x.asnOrgName ?? null, country: x.location ?? null, countryName: x.locationName ?? null };
  })().catch((e) => { errors.radar = msg(e); return null; });

  const [intel, radar] = await Promise.all([intelP, radarP]);
  const fetchedAt = new Date().toISOString();
  const out: IntelIp = { ip, intel, radar, errors, fetchedAt, cached: false };
  await writeCache(env, "ip", ip, { ip, intel, radar, errors }, fetchedAt).catch(() => {});
  return out;
}

export async function intelAsn(env: Env, rawAsn: string, refresh = false): Promise<IntelAsn> {
  const asn = cleanAsnParam(rawAsn);
  const key = String(asn);
  if (!refresh) {
    const hit = await readCache<IntelAsn>(env, "asn", key);
    if (hit) return { ...hit, cached: true };
  }
  const errors: IntelAsn["errors"] = {};

  const intelP = (async (): Promise<IntelAsn["intel"]> => {
    const acc = await accountId(env);
    const r = await cfFetchJson<{ result: any }>(env, `/accounts/${acc}/intel/asn/${asn}`);
    const x = r.result;
    if (!x) return null;
    return { description: x.description ?? null, country: x.country ?? null, type: x.type ?? null };
  })().catch((e) => { errors.intel = msg(e); return null; });

  const radarP = (async (): Promise<IntelAsn["radar"]> => {
    const r = await cfFetchJson<{ result: { asn?: any } }>(env, `/radar/entities/asns/${asn}`);
    const x = r.result?.asn;
    if (!x) return null;
    return {
      name: x.name ?? null, orgName: x.orgName ?? null, country: x.country ?? null, countryName: x.countryName ?? null,
      website: x.website ?? null, aka: x.aka ?? null,
      estimatedUsers: typeof x.estimatedUsers?.estimatedUsers === "number" ? x.estimatedUsers.estimatedUsers : null,
    };
  })().catch((e) => { errors.radar = msg(e); return null; });

  const [intel, radar] = await Promise.all([intelP, radarP]);
  const fetchedAt = new Date().toISOString();
  const out: IntelAsn = { asn, intel, radar, errors, fetchedAt, cached: false };
  await writeCache(env, "asn", key, { asn, intel, radar, errors }, fetchedAt).catch(() => {});
  return out;
}
