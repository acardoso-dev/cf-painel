// Cliente mínimo da API da Cloudflare (REST v4 + GraphQL Analytics).

import type { Env } from "./env";
import { tr } from "./i18n";
import { isImportedZone } from "./imported";

const API = "https://api.cloudflare.com/client/v4";

export class CfError extends Error {
  constructor(msg: string, public status?: number) { super(msg); }
}

/** Zona importada por CSV não existe na Cloudflare: nunca chamar a API com o id dela. */
async function refuseImported(env: Env, zoneId: string | null | undefined) {
  if (zoneId && /^[a-f0-9]{32}$/.test(zoneId) && (await isImportedZone(env, zoneId))) {
    throw new CfError(tr("Zona importada por CSV: não há acesso à API da Cloudflare para ela."), 409);
  }
}

async function call<T>(env: Env, path: string, init: RequestInit = {}): Promise<T> {
  await refuseImported(env, path.match(/^\/zones\/([a-f0-9]{32})(?:[/?]|$)/)?.[1]);
  env.METER?.tick("api");
  const res = await fetch(API + path, {
    ...init,
    headers: {
      Authorization: `Bearer ${env.CF_API_TOKEN}`,
      "Content-Type": "application/json",
      ...(init.headers ?? {}),
    },
  });
  const text = await res.text();
  let body: any;
  try { body = JSON.parse(text); } catch { throw new CfError(tr("Resposta inválida ({0}) em {1}", [res.status, path]), res.status); }
  if (!res.ok || body.success === false) {
    const msg = (body.errors ?? []).map((e: any) => `${e.code}: ${e.message}`).join("; ") || res.statusText;
    throw new CfError(`${path} → ${res.status} ${msg}`, res.status);
  }
  return body as T;
}

/** Edição ligada? Exige ALLOW_WRITE="true". Usa CF_API_TOKEN_WRITE se existir (recomendado: token separado). */
export function writeStatus(env: Env) {
  return {
    enabled: env.ALLOW_WRITE === "true",
    separateToken: !!env.CF_API_TOKEN_WRITE,
  };
}

/** POST/PATCH/PUT/DELETE na REST API, com o token de escrita. */
export async function cfWrite<T = unknown>(env: Env, method: "POST" | "PATCH" | "PUT" | "DELETE", path: string, body?: unknown): Promise<T> {
  if (env.ALLOW_WRITE !== "true") throw Object.assign(new Error(tr("Edição desligada (ALLOW_WRITE). Peça ao administrador do painel.")), { status: 403 });
  const token = env.CF_API_TOKEN_WRITE || env.CF_API_TOKEN;
  const r = await call<{ result: T }>({ ...env, CF_API_TOKEN: token }, path, {
    method, body: body === undefined ? undefined : JSON.stringify(body),
  }).catch((e: CfError) => {
    // 403/401 da Cloudflare = falta permissão de escrita no token. Vira 400 para não parecer sessão expirada.
    if (e.status === 401 || e.status === 403) {
      throw Object.assign(new Error(tr("A Cloudflare recusou: o token não tem permissão de escrita para isso. ({0})", [e.message])), { status: 400 });
    }
    throw Object.assign(new Error(e.message), { status: e.status && e.status < 500 ? 400 : 502 });
  });
  return r.result;
}

// ---------- Tipo do token (pessoa x conta) ----------
// O painel só chama rotas de zona (/zones/..., /graphql), que funcionam igual com os dois tipos de token.
// Esta verificação serve para mostrar qual está em uso e quando expira.

export interface TokenInfo {
  kind: "user" | "account" | "unknown";
  status?: string;
  expires_on?: string | null;
  not_before?: string | null;
  error?: string;
}
const tokenCache = new Map<string, { at: number; info: TokenInfo }>();

async function verifyCall(env: Env, path: string, token: string) {
  env.METER?.tick("api");
  const res = await fetch(API + path, { headers: { Authorization: `Bearer ${token}` } });
  const body = (await res.json().catch(() => ({}))) as { success?: boolean; result?: any; errors?: { code: number; message: string }[] };
  return { ok: res.ok && body.success !== false, body };
}

/** Descobre se o token é de pessoa (/user/tokens/verify) ou de conta (/accounts/:id/tokens/verify). Cache de 30 min por instância. */
export async function tokenInfo(env: Env, which: "read" | "write"): Promise<TokenInfo | null> {
  const token = which === "write" ? env.CF_API_TOKEN_WRITE : env.CF_API_TOKEN;
  if (!token) return null;
  const hit = tokenCache.get(which);
  if (hit && Date.now() - hit.at < (hit.info.kind === "unknown" ? 5 : 30) * 60_000) return hit.info;
  let info: TokenInfo;
  try {
    const u = await verifyCall(env, "/user/tokens/verify", token);
    if (u.ok) {
      info = { kind: "user", status: u.body.result?.status, expires_on: u.body.result?.expires_on ?? null, not_before: u.body.result?.not_before ?? null };
    } else {
      // Token de conta: precisa do ID da conta, que vem da lista de zonas.
      env.METER?.tick("api");
      const zr = await fetch(API + "/zones?per_page=1", { headers: { Authorization: `Bearer ${token}` } });
      const zb = (await zr.json().catch(() => ({}))) as { result?: { account?: { id?: string } }[] };
      const accountId = zb.result?.[0]?.account?.id;
      if (!accountId || !/^[a-f0-9]{32}$/.test(accountId)) {
        info = { kind: "unknown", error: tr("Não foi possível identificar a conta do token (ele consegue listar zonas?).") };
      } else {
        const a = await verifyCall(env, `/accounts/${accountId}/tokens/verify`, token);
        info = a.ok
          ? { kind: "account", status: a.body.result?.status, expires_on: a.body.result?.expires_on ?? null, not_before: a.body.result?.not_before ?? null }
          : { kind: "unknown", error: (a.body.errors ?? []).map((e) => e.message).join("; ") || tr("Token não verificado.") };
      }
    }
  } catch (e) {
    info = { kind: "unknown", error: (e as Error).message };
  }
  tokenCache.set(which, { at: Date.now(), info });
  return info;
}

/** GET paginado da REST API (page/per_page). */
export async function getAll<T>(env: Env, path: string, perPage = 100, maxPages = 50): Promise<T[]> {
  const out: T[] = [];
  for (let page = 1; page <= maxPages; page++) {
    const sep = path.includes("?") ? "&" : "?";
    const body = await call<{ result: T[]; result_info?: { total_pages?: number } }>(
      env, `${path}${sep}page=${page}&per_page=${perPage}`,
    );
    out.push(...(body.result ?? []));
    const total = body.result_info?.total_pages ?? 1;
    if (page >= total || (body.result ?? []).length === 0) break;
  }
  return out;
}

export async function getOne<T>(env: Env, path: string): Promise<T> {
  const body = await call<{ result: T }>(env, path);
  return body.result;
}

export async function graphql<T>(env: Env, query: string, variables: Record<string, unknown>): Promise<T> {
  for (const v of Object.values(variables ?? {})) if (typeof v === "string") await refuseImported(env, v);
  env.METER?.tick("api");
  const res = await fetch(API + "/graphql", {
    method: "POST",
    headers: { Authorization: `Bearer ${env.CF_API_TOKEN}`, "Content-Type": "application/json" },
    body: JSON.stringify({ query, variables }),
  });
  const body = (await res.json()) as { data?: T; errors?: { message: string }[] | null };
  if (!res.ok || (body.errors && body.errors.length)) {
    // A Cloudflare responde HTTP 200 mesmo com erro de GraphQL: sem isso o painel devolveria {error} com status 200.
    throw new CfError(`GraphQL: ${(body.errors ?? []).map((e) => e.message).join("; ") || res.status}`, res.ok ? 502 : res.status);
  }
  return body.data as T;
}

/** Consulta em httpRequestsAdaptiveGroups com o filtro `$f`; devolve o objeto da zona (ou {}). */
export const httpGroups = (env: Env, zoneId: string, filter: Record<string, unknown>, body: string) =>
  graphql<any>(env,
    `query($z: string, $f: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject) { viewer { zones(filter: { zoneTag: $z }) { ${body} } } }`,
    { z: zoneId, f: filter }).then((d) => d?.viewer?.zones?.[0] ?? {});

// ---------- Tipos usados ----------

export interface Zone {
  id: string; name: string; status: string; paused: boolean;
  plan?: { name?: string }; account?: { name?: string };
}
export interface DnsRecord {
  id: string; type: string; name: string; content: string; proxied?: boolean;
  ttl: number; comment?: string | null; modified_on?: string;
}
export interface RulesetMeta {
  id: string; name: string; phase: string; kind: string; description?: string;
  version?: string; last_updated?: string;
}
export interface Rule {
  id: string; action?: string; expression?: string; description?: string; enabled?: boolean;
  ref?: string; action_parameters?: unknown; ratelimit?: unknown; last_updated?: string;
}
export interface IpAccessRule {
  id: string; mode: string; notes?: string; modified_on?: string;
  configuration: { target: string; value: string };
  scope?: { type?: string };
}
export interface ZoneSetting { id: string; value: unknown }

/** GET genérico que devolve o corpo inteiro (result + result_info). */
export const cfFetchJson = <T>(env: Env, path: string) => call<T>(env, path);
