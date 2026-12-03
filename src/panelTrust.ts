// Confia automaticamente, na regra de WAF "Bloquear este painel" (modelo em web/src/write.tsx), no IP
// de quem acabou de autenticar com sucesso pelo Cloudflare Access — só quando essa regra usa a ação
// "managed_challenge". NUNCA mexe numa regra com ação "block": um IP novo (rede trocada, 4G, VPN) ficaria
// bloqueado antes mesmo de conseguir autenticar, então a automação não teria como "aprender" esse IP — é
// exatamente por isso que o modelo usa desafio gerenciado por padrão.
//
// Não recria a regra do zero: só acrescenta o IP na lista já existente (texto), preservando qualquer
// condição de ASN e o resto da regra tal como está. Se o formato não bater com o esperado, não mexe —
// prefere não fazer nada a reescrever às cegas uma regra de segurança.

import type { Env } from "./env";
import { cfWrite } from "./cf";
import { audit } from "./write";
import { syncZoneConfig } from "./sync";

const MARKER = "Auto-confiança do painel";
const MAX_IPS = 30;

interface CachedRule { id: string; ruleset_id: string; expression: string; description: string | null; enabled: number; ref: string | null }

export async function autoTrustLogin(env: Env, hostname: string, who: string, ip: string | null): Promise<void> {
  if (!ip || env.ALLOW_WRITE !== "true") return;
  try {
    const apex = hostname.split(".").slice(-2).join(".");
    const zone = await env.DB.prepare("SELECT id FROM zones WHERE name = ?").bind(apex).first<{ id: string }>();
    if (!zone) return;
    const rule = await env.DB.prepare(
      `SELECT r.id, r.ruleset_id, r.expression, r.description, r.enabled, r.ref FROM rules r
         JOIN rulesets s ON s.zone_id = r.zone_id AND s.id = r.ruleset_id
        WHERE r.zone_id = ? AND s.phase = 'http_request_firewall_custom' AND s.kind = 'zone'
          AND r.action = 'managed_challenge' AND r.description LIKE ?`,
    ).bind(zone.id, `%${MARKER}%`).first<CachedRule>();
    if (!rule || !rule.expression.includes(`"${hostname}"`)) return; // sem regra, ou é de outro host

    const m = /not ip\.src in \{([^}]*)\}/.exec(rule.expression);
    if (!m) return; // formato inesperado (ex.: sem condição de IP ainda): não tenta adivinhar
    const current = m[1].trim().split(/\s+/).filter(Boolean);
    if (current.includes(ip)) return; // já confiado, nada a fazer
    if (current.length >= MAX_IPS) { console.error(`panelTrust: limite de ${MAX_IPS} IPs em ${hostname}; ${ip} não adicionado (remova algum manualmente).`); return; }

    const expression = rule.expression.replace(m[0], `not ip.src in {${[...current, ip].join(" ")}}`);
    const payload: Record<string, unknown> = { action: "managed_challenge", expression, description: rule.description ?? "", enabled: !!rule.enabled };
    if (rule.ref) payload.ref = rule.ref;
    await cfWrite(env, "PATCH", `/zones/${zone.id}/rulesets/${rule.ruleset_id}/rules/${rule.id}`, payload);
    await audit(env, who, zone.id, "panel_trust.auto_add", rule.description || rule.id, { ip_count: current.length }, { ip_count: current.length + 1, added: ip }, "ok");
    await syncZoneConfig(env, zone.id).catch((e) => console.error("panelTrust resync:", (e as Error).message));
    console.log(`panelTrust: IP ${ip} adicionado à regra "${rule.description}" em ${hostname} (login de ${who}).`);
  } catch (e) {
    console.error("panelTrust:", (e as Error).message);
  }
}
