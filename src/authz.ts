// Autorização: papéis (leitor x analista) e zonas visíveis por usuário.
//
// Variáveis (wrangler.toml [vars]); cada entrada é separada por vírgula:
//   ANALYSTS  = "ana@empresa.com, @empresa.com, group:SOC"   → quem pode alterar (sincronizar, triagem, vereditos)
//               vazio = todo usuário aprovado é analista SÓ se ALLOW_WRITE != "true" (nada a alterar na Cloudflare).
//               Com ALLOW_WRITE="true" a lista vazia falha fechado: todos viram leitores.
//   ZONE_ACL  = '{"group:SOC":["*"], "joao@empresa.com":["exemplo.com"]}' → zonas por usuário/grupo
//               vazio = todos veem todas as zonas.
// "group:<nome>" usa os grupos do IdP devolvidos por /cdn-cgi/access/get-identity.

import type { Env } from "./env";
import type { Identity } from "./access";
import { tr } from "./i18n";

export type Role = "viewer" | "analyst";

export interface Principal extends Identity {
  role: Role;
  /** null = todas as zonas */
  zoneNames: string[] | null;
  groups: string[];
}

const groupCache = new Map<string, { at: number; groups: string[] }>();
const GROUP_TTL = 5 * 60_000;

function entries(v?: string) {
  return (v || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}

function matches(entry: string, email: string, groups: string[]) {
  const e = entry.trim().toLowerCase();
  if (!e) return false;
  if (e === "*") return true;
  if (e.startsWith("group:")) return groups.includes(e.slice(6).trim());
  if (e.startsWith("@")) return email.endsWith(e);
  return email === e;
}

function parseAcl(v?: string): Record<string, string[]> | null {
  if (!v || !v.trim()) return null;
  try {
    const o = JSON.parse(v);
    if (!o || typeof o !== "object" || Array.isArray(o)) throw new Error();
    return o as Record<string, string[]>;
  } catch {
    // ACL inválida: fecha tudo em vez de abrir tudo.
    console.error("ZONE_ACL inválida — nenhuma zona liberada.");
    return {};
  }
}

/** Grupos do IdP do usuário (só consultados se a configuração usa "group:"). */
async function fetchGroups(req: Request, token: string | null, email: string): Promise<string[]> {
  if (!token) return [];
  const key = `${email}:${token.slice(-16)}`;
  const hit = groupCache.get(key);
  if (hit && Date.now() - hit.at < GROUP_TTL) return hit.groups;
  try {
    const host = new URL(req.url).host;
    const res = await fetch(`https://${host}/cdn-cgi/access/get-identity`, {
      headers: { Cookie: `CF_Authorization=${token}` },
    });
    if (!res.ok) return [];
    const body = (await res.json()) as { groups?: ({ name?: string; email?: string; id?: string } | string)[] };
    const groups = (body.groups || []).flatMap((g) =>
      typeof g === "string" ? [g] : [g.name, g.email, g.id].filter(Boolean) as string[],
    ).map((s) => s.toLowerCase());
    groupCache.set(key, { at: Date.now(), groups });
    if (groupCache.size > 500) groupCache.clear();
    return groups;
  } catch {
    return [];
  }
}

export async function resolvePrincipal(req: Request, env: Env, who: Identity, token: string | null): Promise<Principal> {
  const email = who.email.toLowerCase();
  const analysts = entries(env.ANALYSTS);
  const acl = parseAcl(env.ZONE_ACL);
  const needGroups = !who.dev && (analysts.some((a) => a.startsWith("group:")) ||
    Object.keys(acl || {}).some((k) => k.trim().toLowerCase().startsWith("group:")));
  const groups = needGroups ? await fetchGroups(req, token, email) : [];

  // Lista vazia só libera o papel de analista quando a escrita na Cloudflare está desligada.
  const openList = !analysts.length && env.ALLOW_WRITE !== "true";
  const role: Role = who.dev || openList || analysts.some((a) => matches(a, email, groups)) ? "analyst" : "viewer";

  let zoneNames: string[] | null = null;
  if (acl && !who.dev) {
    const set = new Set<string>();
    for (const [k, zones] of Object.entries(acl)) {
      if (!matches(k, email, groups) || !Array.isArray(zones)) continue;
      for (const z of zones) set.add(String(z).toLowerCase());
    }
    zoneNames = set.has("*") ? null : [...set];
  }
  return { ...who, role, zoneNames, groups };
}

/** IDs de zona liberados para o usuário (null = todas). */
export async function allowedZoneIds(env: Env, p: Principal): Promise<string[] | null> {
  if (p.zoneNames === null) return null;
  if (!p.zoneNames.length) return [];
  const ph = p.zoneNames.map(() => "?").join(",");
  const r = await env.DB.prepare(`SELECT id FROM zones WHERE lower(name) IN (${ph})`).bind(...p.zoneNames).all<{ id: string }>();
  return r.results.map((x) => x.id);
}

export const canSeeZone = (allowed: string[] | null, zoneId: string) => allowed === null || allowed.includes(zoneId);

/** Chave curta que separa o cache de respostas por perfil de acesso (papel + zonas). */
export function cacheScope(p: Principal): string {
  const zones = p.zoneNames === null ? "all" : "z:" + [...p.zoneNames].sort().join("|");
  return `${p.role}:${zones}`;
}

export class Forbidden extends Error {
  status = 403;
  constructor(msg = tr("Seu perfil é somente leitura para esta ação.")) { super(msg); }
}

export function requireAnalyst(p: Principal) {
  if (p.role !== "analyst") throw new Forbidden();
}

/**
 * M2: no máximo uma ação manual pesada (sincronizar/correlacionar) a cada N minutos por usuário.
 * `kind` isola o cooldown por ação — ações com minutos diferentes (ex.: sync-feeds, 60 min, pra não
 * bater a API do ThreatFox a cada clique) não podem compartilhar a trava com o Retro-hunt/teste de
 * fumaça (5 min), senão uma bloquearia a outra por muito mais tempo do que o esperado.
 */
export async function manualRateLimit(env: Env, p: Principal, minutes = 5, kind = "manual") {
  const id = `user:${p.email.toLowerCase()}`;
  const row = await env.DB.prepare("SELECT last_run FROM sync_state WHERE zone_id = ? AND kind = ?")
    .bind(id, kind).first<{ last_run: string | null }>();
  const last = row?.last_run ? Date.parse(row.last_run) : 0;
  const wait = last + minutes * 60_000 - Date.now();
  if (wait > 0) {
    throw Object.assign(new Error(tr("Aguarde {0} min para uma nova sincronização manual. A coleta automática continua a cada 10 min.", [Math.ceil(wait / 60_000)])), { status: 429 });
  }
  await env.DB.prepare(
    "INSERT INTO sync_state (zone_id, kind, last_run) VALUES (?, ?, ?) ON CONFLICT(zone_id, kind) DO UPDATE SET last_run = excluded.last_run",
  ).bind(id, kind, new Date().toISOString()).run();
}
