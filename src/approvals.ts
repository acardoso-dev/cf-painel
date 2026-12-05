// Aprovação de duas pessoas para ações de alto risco (tabela approvals do schema.sql).
// Quem pede grava o pedido; outro analista aprova ou rejeita. Só a aprovação executa a alteração.
//
// [INPUT]: dispatchWrite/riskOf de writeRoutes.ts; audit e requireRecentLogin de write.ts
// [OUTPUT]: approvalRequired, queueApproval, listApprovals, decideApproval
// [POS]: guarda das ações de risco entre api.ts e write.ts; o pedido nunca executa nada por si só.
// [PROTOCOL]: Update this header on change, then check CLAUDE.md

import type { Env } from "./env";
import { nowIso } from "./env";
import type { Principal } from "./authz";
import { audit, requireRecentLogin } from "./write";
import { dispatchWrite, type WriteCall } from "./writeRoutes";
import { tr } from "./i18n";

const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });
export const APPROVAL_TTL_HOURS = 24;
const MAX_PENDING_PER_USER = 10;

/**
 * Exige aprovação quando RISKY_APPROVAL != "false" E existe um segundo analista possível.
 * Com ANALYSTS de uma só pessoa (um e-mail exato), ninguém poderia aprovar: vale só o login recente.
 */
export function approvalRequired(env: Env): boolean {
  if (env.RISKY_APPROVAL === "false") return false;
  const list = (env.ANALYSTS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const onlyOnePerson = list.length === 1 && !list[0].startsWith("@") && !list[0].startsWith("group:") && list[0] !== "*";
  return !onlyOnePerson;
}

export async function queueApproval(env: Env, who: Principal, zoneId: string, label: string, call: WriteCall) {
  const mine = await env.DB.prepare("SELECT COUNT(*) AS n FROM approvals WHERE requested_by = ? AND status = 'pending'")
    .bind(who.email).first<{ n: number }>();
  if ((mine?.n ?? 0) >= MAX_PENDING_PER_USER) throw bad(tr("Você já tem {0} pedidos aguardando aprovação.", [MAX_PENDING_PER_USER]), 429);
  const summary = `${label}: ${call.kind}${call.target ? " " + call.target : ""}`.slice(0, 300);
  const r = await env.DB.prepare("INSERT INTO approvals (zone_id, action, summary, payload, requested_by, requested_at) VALUES (?,?,?,?,?,?)")
    .bind(zoneId, call.kind, summary, JSON.stringify(call), who.email, nowIso()).run();
  const id = (r.meta as any)?.last_row_id ?? null;
  await audit(env, who, zoneId, "approval.request", summary, null, { approval_id: id, call }, "pendente");
  return { ok: true, pending: true, approval_id: id, message: tr("Ação de alto risco ({0}): aguardando aprovação de outro analista (válida por {1} h).", [label, APPROVAL_TTL_HOURS]) };
}

export async function listApprovals(env: Env, allowed: string[] | null) {
  const since = new Date(Date.now() - 30 * 86400_000).toISOString();
  const rows = (await env.DB.prepare(
    `SELECT a.id, a.zone_id, z.name AS zone_name, a.action, a.summary, a.payload, a.status, a.requested_by, a.requested_at, a.decided_by, a.decided_at
       FROM approvals a LEFT JOIN zones z ON z.id = a.zone_id WHERE a.requested_at >= ? ORDER BY a.id DESC LIMIT 200`).bind(since).all<any>()).results;
  const cutoff = Date.now() - APPROVAL_TTL_HOURS * 3600_000;
  return rows
    .filter((r) => allowed === null || (r.zone_id && allowed.includes(r.zone_id)))
    .map((r) => ({ ...r, status: r.status === "pending" && Date.parse(r.requested_at) < cutoff ? "expired" : r.status }));
}

/** Aprova (executa) ou rejeita. O aprovador não pode ser quem pediu; quem pediu pode cancelar (rejeitar). */
export async function decideApproval(env: Env, who: Principal, allowed: string[] | null, id: number, decision: "approve" | "reject") {
  const row = await env.DB.prepare("SELECT * FROM approvals WHERE id = ?").bind(id).first<any>();
  if (!row || (allowed !== null && !allowed.includes(row.zone_id))) throw bad(tr("Pedido não encontrado."), 404);
  const own = row.requested_by.toLowerCase() === who.email.toLowerCase();
  if (decision === "approve") {
    if (own) throw bad(tr("Quem pediu não pode aprovar o próprio pedido."), 403);
    requireRecentLogin(env, who, tr("aprovar ação de risco"));
  }
  const cutoff = new Date(Date.now() - APPROVAL_TTL_HOURS * 3600_000).toISOString();
  const status = decision === "approve" ? "approved" : "rejected";
  // Reivindica de forma atômica: dois cliques simultâneos não executam duas vezes.
  const claim = await env.DB.prepare("UPDATE approvals SET status = ?, decided_by = ?, decided_at = ? WHERE id = ? AND status = 'pending' AND requested_at >= ?")
    .bind(status, who.email, nowIso(), id, cutoff).run();
  if (!claim.meta.changes) throw bad(tr("O pedido não está mais pendente (já decidido ou expirado)."), 409);
  if (decision === "reject") {
    await audit(env, who, row.zone_id, "approval.reject", row.summary, { requested_by: row.requested_by }, null, own ? "cancelado" : "rejeitado");
    return { ok: true, message: own ? tr("Pedido cancelado.") : tr("Pedido rejeitado.") };
  }

  // Executa como o solicitante (o log mostra quem pediu); o segundo fator é a aprovação, então o login recente
  // do solicitante não vale mais (o do aprovador já foi exigido acima).
  const call = JSON.parse(row.payload) as WriteCall;
  const asRequester: Principal = { ...who, email: row.requested_by, sessionStart: Date.now() };
  await audit(env, who, row.zone_id, "approval.approve", row.summary, { requested_by: row.requested_by }, { approval_id: id }, "ok");
  try {
    const out = await dispatchWrite(env, asRequester, row.zone_id, call);
    if (out === null) throw bad(tr("rota não encontrada"), 404);
    return out;
  } catch (e) {
    await env.DB.prepare("UPDATE approvals SET status = 'failed' WHERE id = ?").bind(id).run().catch(() => {});
    throw e;
  }
}
