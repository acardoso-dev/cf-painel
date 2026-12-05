// Roteador das alterações na Cloudflare (/api/zones/:id/write/...) e classificação de risco.
// Usado por api.ts (pedido direto) e por approvals.ts (execução depois da aprovação):
// as duas entradas passam pelo mesmo despacho, então nenhuma ação escapa das validações de write.ts.
//
// [INPUT]: handlers de write.ts
// [OUTPUT]: dispatchWrite, riskOf
// [POS]: camada fina entre a rota HTTP e write.ts; não valida nada por conta própria.
// [PROTOCOL]: Update this header on change, then check CLAUDE.md

import type { Env } from "./env";
import type { Principal } from "./authz";
import { tr } from "./i18n";
import { bulkIpRules, createIpRule, createWafRule, deleteIpRule, deleteWafRule, isRiskySetting, updateDns, updateSetting, updateWafRule } from "./write";

export interface WriteCall { kind: string; method: string; target: string; body: any }

/** Executa uma alteração. Devolve null se a combinação kind+método não existe. */
export async function dispatchWrite(env: Env, who: Principal, zoneId: string, c: WriteCall): Promise<unknown | null> {
  const { kind, method, target, body } = c;
  if (kind === "ip-rules-bulk" && method === "POST") return bulkIpRules(env, who, zoneId, body);
  if (kind === "ip-rules" && method === "POST") return createIpRule(env, who, zoneId, body);
  if (kind === "ip-rules" && method === "DELETE" && target) return deleteIpRule(env, who, zoneId, target);
  if (kind === "waf-rules" && method === "POST" && !target) return createWafRule(env, who, zoneId, body);
  if (kind === "waf-rules" && method === "DELETE" && target) return deleteWafRule(env, who, zoneId, target);
  if (kind === "waf-rules" && method === "PATCH" && target) return updateWafRule(env, who, zoneId, target, body);
  if (kind === "settings" && method === "PATCH" && target) return updateSetting(env, who, zoneId, target, body);
  if (kind === "dns" && method === "PATCH" && target) return updateDns(env, who, zoneId, target, body);
  return null;
}

/**
 * Rótulo da ação de alto risco, ou null se a ação é comum. Critério (o mesmo de requireRecentLogin em write.ts):
 * liberar IP, regra "ignorar", trocar o destino de um registro DNS e enfraquecer SSL/TLS ou o nível de segurança.
 */
export async function riskOf(env: Env, zoneId: string, c: WriteCall): Promise<string | null> {
  const { kind, method, target, body } = c;
  if ((kind === "ip-rules" || kind === "ip-rules-bulk") && method === "POST" && body?.mode === "whitelist") return tr("liberação de IP");
  if (kind === "waf-rules" && method === "POST" && !target && body?.action === "skip") return tr("regra ignorar");
  if (kind === "settings" && method === "PATCH" && isRiskySetting(target, body?.value)) return tr("enfraquecer {0}", [target]);
  if (kind === "dns" && method === "PATCH" && body?.content !== undefined && /^[a-f0-9]{32}$/.test(target)) {
    const rec = await env.DB.prepare("SELECT content FROM dns_records WHERE zone_id = ? AND id = ?").bind(zoneId, target).first<{ content: string }>();
    if (rec && String(body.content).trim() !== rec.content) return tr("alterar destino DNS");
  }
  return null;
}
