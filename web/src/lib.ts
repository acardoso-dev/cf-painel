
import { tr, locale, getLang } from "./i18n";// Tipos, chamadas à API e formatação compartilhados pelo painel.

export interface Zone {
  id: string;
  name: string;
  status: string;
  plan: string | null;
  paused: number;
  events_last_run: string | null;
  events_error: string | null;
  config_last_run: string | null;
  config_error: string | null;
  events_24h: number;
}

export interface KeyCount { key: string; n: number; label?: string; source?: string; country?: string; asn?: string; last_seen?: string }

export interface Summary {
  bucket: "hour" | "day";
  total: { n: number; ips: number };
  byAction: KeyCount[];
  bySource: KeyCount[];
  countries: KeyCount[];
  ips: KeyCount[];
  paths: KeyCount[];
  hosts: KeyCount[];
  asns: KeyCount[];
  rules: KeyCount[];
  timeline: { bucket: string; action: string; n: number }[];
}

export interface SecEvent {
  datetime: string; ray_name: string; action: string; source: string; rule_id: string;
  ruleset_id: string | null; description: string | null; rule_description: string | null; kind: string | null;
  client_ip: string | null; client_asn: string | null; client_asn_desc: string | null; country: string | null;
  host: string | null; method: string | null; path: string | null; query: string | null; user_agent: string | null;
  edge_status: number | null; origin_status: number | null; sample_interval: number | null;
}

export interface Ruleset { id: string; name: string; phase: string; kind: string; version: string | null; last_updated: string | null }
export interface Rule {
  id: string; ruleset_id: string; phase: string; position: number; action: string | null; expression: string | null;
  description: string | null; enabled: number; action_parameters: string | null; ratelimit: string | null; hits_7d: number;
}
export interface IpRule { id: string; mode: string; target: string; value: string; notes: string | null; scope: string | null; modified_on: string | null }
export interface DnsRecord { id: string; type: string; name: string; content: string; proxied: number; ttl: number; comment: string | null; modified_on: string | null }

export type Filters = Partial<Record<"action" | "source" | "ip" | "country" | "host" | "path" | "rule" | "asn" | "method" | "q", string>>;

// Depois de uma sincronização manual, pede ao Worker para ignorar o cache por alguns segundos.
let freshUntil = 0;
export const markFresh = (ms = 20_000) => { freshUntil = Date.now() + ms; };

// Status da sessão própria do painel (teto de 8h desde o login + 30min de ociosidade), por cima da
// sessão do Access. Ver src/session.ts no Worker.
export interface SessionInfo {
  sessionStart: number; sessionExpiresAt: number; lastSeen: number; idleExpiresAt: number;
  sessionExpired: boolean; idleExpired: boolean; limits: { sessionHours: number; idleMinutes: number };
}
// Papel do usuário (o Worker decide; aqui só esconde o que ele recusaria).
export interface Me { email: string; role: "viewer" | "analyst"; scope: "all" | "restricted"; session: SessionInfo; dev?: boolean }
let me: Me | null = null;
const meListeners = new Set<() => void>();
export const setMe = (m: Me) => { me = m; meListeners.forEach((f) => f()); };
export const subscribeMe = (f: () => void) => { meListeners.add(f); return () => { meListeners.delete(f); }; };
export const getMe = () => me;

let session: SessionInfo | null = null;
const sessionListeners = new Set<() => void>();
export const setSession = (s: SessionInfo) => { session = s; sessionListeners.forEach((f) => f()); };
export const subscribeSession = (f: () => void) => { sessionListeners.add(f); return () => { sessionListeners.delete(f); }; };
export const getSession = () => session;

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (Date.now() < freshUntil && (!init.method || init.method === "GET")) path += (path.includes("?") ? "&" : "?") + "fresh=1";
  const res = await fetch(path, {
    credentials: "same-origin",
    ...init,
    headers: { "X-Requested-With": "panel", "X-Lang": getLang(), ...(init.headers || {}) },
  });
  if (res.status === 403 && !(res.headers.get("Content-Type") || "").includes("application/json")) {
    // 403 em texto puro vem do Worker quando o JWT do Access falta ou expirou.
    window.dispatchEvent(new Event("panel:session-expired"));
    throw new Error(tr("Sessão do Access expirada ou acesso negado. Entre novamente."));
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && (data as { code?: string }).code) {
    // Teto de 8h ou 30min de ociosidade do próprio painel (não é o Access): ver SessionExpiredDialog.
    window.dispatchEvent(new CustomEvent("panel:app-session-expired", { detail: (data as { code: string }).code }));
    throw new Error((data as { error?: string }).error || tr("Sessão encerrada."));
  }
  if (!res.ok) throw new Error((data as { error?: string }).error || `HTTP ${res.status}`);
  // Toda chamada autenticada (fora /me e /session/renew) reinicia a ociosidade no Worker: reflete isso
  // localmente na hora, sem esperar o próximo /api/me, para o relógio ficar em sincronia.
  if (session && path !== "/api/me" && !path.startsWith("/api/session/renew")) {
    setSession({ ...session, lastSeen: Date.now(), idleExpiresAt: Date.now() + session.limits.idleMinutes * 60_000 });
  }
  return data as T;
}

/** Confirma presença após o aviso de ociosidade. Lança se as 8h totais já tiverem passado. */
export async function renewSession(): Promise<SessionInfo> {
  const r = await api<{ ok: true; session: SessionInfo }>("/api/session/renew", { method: "POST" });
  setSession(r.session);
  return r.session;
}

export const qs = (params: Record<string, string | number | undefined>) => {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") p.set(k, String(v));
  const s = p.toString();
  return s ? `?${s}` : "";
};

export const fmtN = (n: number | null | undefined) => Number(n || 0).toLocaleString(locale());
export const fmtDt = (s: string | null | undefined) => (s ? new Date(s).toLocaleString(locale()) : "—");
export function ago(s: string | null | undefined) {
  if (!s) return tr("nunca");
  const m = Math.round((Date.now() - Date.parse(s)) / 60000);
  if (m < 1) return tr("agora");
  if (m < 60) return tr("há {0} min", [m]);
  if (m < 1440) return tr("há {0} h", [Math.round(m / 60)]);
  return tr("há {0} d", [Math.round(m / 1440)]);
}
export const labelHours = (h: number) => (h < 24 ? `${h} h` : h === 24 ? "24 h" : tr("{0} dias", [h / 24]));

export type ActionClass = "block" | "challenge" | "allow" | "log" | "other";
export function actionClass(a: string | null | undefined): ActionClass {
  const s = String(a || "").toLowerCase();
  if (["block", "drop", "connectionclose", "connection_close"].includes(s)) return "block";
  if (s.includes("challenge")) return "challenge";
  if (["allow", "skip", "bypass", "whitelist"].includes(s)) return "allow";
  if (s === "log") return "log";
  return "other";
}
export const ACTION_LABELS: Record<ActionClass, string> = {
  block: tr("Bloqueio"), challenge: tr("Desafio"), allow: tr("Permitido/Skip"), log: "Log", other: tr("Outros"),
};

export const PHASE_LABELS: Record<string, string> = {
  http_request_firewall_custom: "WAF — Custom rules",
  http_request_firewall_managed: tr("WAF — Managed rules (execução/exceções)"),
  http_ratelimit: "Rate limiting",
  http_request_sbfm: "Super Bot Fight Mode",
  http_request_dynamic_redirect: "Redirect rules",
  http_request_transform: "Transform rules (URL rewrite)",
  http_request_late_transform: tr("Transform rules (headers de requisição)"),
  http_response_headers_transform: tr("Transform rules (headers de resposta)"),
  http_config_settings: "Configuration rules",
  http_request_origin: "Origin rules",
  http_request_cache_settings: "Cache rules",
  ddos_l7: "DDoS L7 (overrides)",
  http_custom_errors: "Custom error rules",
};

export const FILTER_LABELS: Record<string, string> = {
  action: tr("Ação"), source: tr("Serviço"), ip: "IP", country: tr("País"), host: "Host", path: "Path",
  rule: tr("Regra"), asn: "ASN", method: tr("Método"), q: tr("Busca"),
};

/**
 * Encerra a sessão do Cloudflare Access. A URL /cdn-cgi/access/logout é tratada pela própria
 * Cloudflare (antes do Worker): apaga o cookie do aplicativo e revoga a sessão do Access.
 */
export function logout() {
  try { sessionStorage.clear(); } catch { /* ignore */ }
  window.location.replace("/cdn-cgi/access/logout");
}
