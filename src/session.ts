// Expiração de sessão do painel: absoluta (desde o login no Access) e por ociosidade.
//
// O Access tem sua própria duração de sessão (Zero Trust → Settings → Session Duration), mas ela não
// aparece no painel e pode ser mais longa do que o desejado aqui. Este módulo impõe, por cima, um teto
// próprio: 8 h desde o login (via "iat" do token, que só muda com um login novo) e 30 min sem nenhuma
// chamada autenticada. Passado qualquer um dos dois, as rotas são bloqueadas (exceto /api/me e
// /api/session/renew) até o usuário confirmar presença (ociosidade) ou entrar de novo (sessão).

import type { Env } from "./env";
import type { Identity } from "./access";
import { tr } from "./i18n";

export const SESSION_HOURS = 8;
export const IDLE_MINUTES = 30;

export interface SessionStatus {
  sessionStart: number; // epoch ms — login no Access (iat)
  sessionExpiresAt: number;
  lastSeen: number; // epoch ms — última chamada autenticada observada
  idleExpiresAt: number;
  sessionExpired: boolean;
  idleExpired: boolean;
  limits: { sessionHours: number; idleMinutes: number };
}

/** Lê (sem gravar) a última atividade conhecida; null se este usuário nunca foi visto. */
async function readActivity(env: Env, email: string): Promise<{ last_seen: string } | null> {
  return env.DB.prepare("SELECT last_seen FROM user_activity WHERE email = ?").bind(email).first<{ last_seen: string }>();
}

/** Monta o status atual sem gravar nada (usado por /api/me, inclusive quando já expirou). */
export async function sessionStatus(env: Env, who: Identity): Promise<SessionStatus> {
  const now = Date.now();
  const sessionExpiresAt = who.sessionStart + SESSION_HOURS * 3600_000;
  const row = await readActivity(env, who.email.toLowerCase());
  const lastSeen = row ? Date.parse(row.last_seen) : now;
  const idleExpiresAt = lastSeen + IDLE_MINUTES * 60_000;
  return {
    sessionStart: who.sessionStart, sessionExpiresAt,
    lastSeen, idleExpiresAt,
    sessionExpired: now >= sessionExpiresAt,
    idleExpired: now >= idleExpiresAt,
    limits: { sessionHours: SESSION_HOURS, idleMinutes: IDLE_MINUTES },
  };
}

export class SessionExpired extends Error {
  status = 401;
  constructor(public code: "session_expired" | "idle_expired", msg: string) { super(msg); }
}

/**
 * Confere o status e, se a sessão ainda estiver válida, registra a atividade (reinicia a janela de
 * ociosidade). Se já expirou (sessão ou ociosidade), NÃO grava — assim um usuário ocioso continua
 * bloqueado até confirmar presença em /api/session/renew, em vez de se renovar sozinho por acidente.
 */
export async function touchOrThrow(env: Env, who: Identity): Promise<void> {
  const s = await sessionStatus(env, who);
  if (s.sessionExpired) {
    throw new SessionExpired("session_expired", tr("Sessão expirada após {0} h. Entre novamente.", [SESSION_HOURS]));
  }
  if (s.idleExpired) {
    throw new SessionExpired("idle_expired", tr("Sessão encerrada por {0} min de inatividade. Confirme para continuar.", [IDLE_MINUTES]));
  }
  const now = new Date().toISOString();
  await env.DB.prepare(
    "INSERT INTO user_activity (email, session_start, last_seen) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET last_seen = excluded.last_seen",
  ).bind(who.email.toLowerCase(), new Date(who.sessionStart).toISOString(), now).run();
}

/** Confirma presença após ociosidade: só funciona se a sessão (8h) ainda não tiver expirado. */
export async function renewIdle(env: Env, who: Identity): Promise<SessionStatus> {
  const s = await sessionStatus(env, who);
  if (s.sessionExpired) throw new SessionExpired("session_expired", tr("Sessão expirada após {0} h. Entre novamente.", [SESSION_HOURS]));
  const now = new Date().toISOString();
  await env.DB.prepare(
    "INSERT INTO user_activity (email, session_start, last_seen) VALUES (?, ?, ?) ON CONFLICT(email) DO UPDATE SET last_seen = excluded.last_seen",
  ).bind(who.email.toLowerCase(), new Date(who.sessionStart).toISOString(), now).run();
  return sessionStatus(env, who);
}
