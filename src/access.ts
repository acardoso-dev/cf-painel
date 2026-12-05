// Validação do JWT do Cloudflare Access (Cf-Access-Jwt-Assertion).
// Defesa em profundidade: mesmo que alguém alcance o Worker sem passar pelo
// Access (ex.: rota esquecida), a requisição é recusada.

import type { Env } from "./env";
import { tr } from "./i18n";

interface Jwk extends JsonWebKey { kid: string }
interface JwtPayload {
  aud: string | string[];
  iss: string;
  exp: number;
  iat?: number;
  nbf?: number;
  email?: string;
  sub?: string;
  common_name?: string; // service tokens
}

let keyCache: { fetchedAt: number; keys: Map<string, CryptoKey> } | null = null;
const KEY_TTL_MS = 10 * 60 * 1000;

function b64urlDecode(s: string): Uint8Array {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function getKeys(teamDomain: string, force = false): Promise<Map<string, CryptoKey>> {
  if (!force && keyCache && Date.now() - keyCache.fetchedAt < KEY_TTL_MS) return keyCache.keys;
  const res = await fetch(`https://${teamDomain}/cdn-cgi/access/certs`);
  if (!res.ok) throw new Error(tr("Falha ao obter certificados do Access: {0}", [res.status]));
  const body = (await res.json()) as { keys: Jwk[] };
  const keys = new Map<string, CryptoKey>();
  for (const jwk of body.keys) {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    keys.set(jwk.kid, key);
  }
  keyCache = { fetchedAt: Date.now(), keys };
  return keys;
}

export interface Identity { email: string; dev?: boolean; /** epoch ms do "iat" do token (login no Access); ausente (dev) = Date.now() na resolução. */ sessionStart: number }

export async function verifyAccess(req: Request, env: Env): Promise<Identity | null> {
  const url = new URL(req.url);
  // O bypass só vale em desenvolvimento local: hostname de loopback E nenhuma marca da borda da Cloudflare.
  // Toda requisição que chega pela borda (inclusive service binding) traz cf-ray; o `wrangler dev` não.
  if (
    env.DEV_BYPASS_ACCESS === "true" &&
    (url.hostname === "localhost" || url.hostname === "127.0.0.1") &&
    !req.headers.get("cf-ray")
  ) {
    return { email: "dev@localhost", dev: true, sessionStart: Date.now() };
  }

  if (!env.ACCESS_TEAM_DOMAIN || !env.ACCESS_AUD || env.ACCESS_AUD.startsWith("COLE_AQUI")) {
    console.error("ACCESS_TEAM_DOMAIN/ACCESS_AUD não configurados — negando acesso.");
    return null;
  }

  const token = accessToken(req);
  if (!token) return null;

  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [h, p, s] = parts;

  let header: { alg: string; kid: string };
  let payload: JwtPayload;
  try {
    header = JSON.parse(new TextDecoder().decode(b64urlDecode(h)));
    payload = JSON.parse(new TextDecoder().decode(b64urlDecode(p)));
  } catch {
    return null;
  }
  if (header.alg !== "RS256") return null;

  let keys = await getKeys(env.ACCESS_TEAM_DOMAIN);
  let key = keys.get(header.kid);
  if (!key) {
    keys = await getKeys(env.ACCESS_TEAM_DOMAIN, true); // rotação de chave
    key = keys.get(header.kid);
  }
  if (!key) return null;

  const ok = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    b64urlDecode(s),
    new TextEncoder().encode(`${h}.${p}`),
  );
  if (!ok) return null;

  const now = Math.floor(Date.now() / 1000);
  const auds = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!auds.includes(env.ACCESS_AUD)) return null;
  if (payload.iss !== `https://${env.ACCESS_TEAM_DOMAIN}`) return null;
  // Falha fechado: exp e iat são obrigatórios e numéricos (sem iat o teto absoluto de 8 h se anularia).
  if (typeof payload.exp !== "number" || typeof payload.iat !== "number") return null;
  if (payload.exp < now - 30) return null;
  if (payload.iat > now + 30) return null;
  if (payload.nbf !== undefined && (typeof payload.nbf !== "number" || payload.nbf > now + 30)) return null;

  return {
    email: payload.email ?? payload.common_name ?? payload.sub ?? "desconhecido",
    sessionStart: payload.iat * 1000,
  };
}

/** JWT do Access enviado pela borda (cabeçalho) ou pelo navegador (cookie). */
export function accessToken(req: Request): string | null {
  return req.headers.get("Cf-Access-Jwt-Assertion") ??
    parseCookie(req.headers.get("Cookie") ?? "")["CF_Authorization"] ?? null;
}

function parseCookie(c: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of c.split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
