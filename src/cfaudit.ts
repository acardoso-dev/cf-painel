// Log de auditoria da conta Cloudflare (quem mudou o quê): leitura e alerta de ações sensíveis.
// Precisa de token com "Account Settings: Read" (token de conta ou de usuário com esse escopo).

import type { Env } from "./env";
import { getOne, cfFetchJson } from "./cf";
import { notify, settingsLink, zoneLink } from "./alerts";
import { tr } from "./i18n";

export interface AuditEntry { id: string; when: string; actor: string; ip: string | null; action: string; resource: string; zone: string | null; result: string | null; sensitive: boolean }

const SENSITIVE = /token|member|invit|role|permission|mfa|2fa|sso|api[ _-]?key|billing|delet|transfer|access|firewall|waf|ruleset|dns/i;
const VERY_SENSITIVE = /token|member|invit|role|permission|mfa|2fa|sso|api[ _-]?key|billing|transfer|delet/i;

let cache: { at: number; key: string; data: { account: string; entries: AuditEntry[] } } | null = null;

async function accountId(env: Env): Promise<string> {
  const z = await getOne<any[]>(env, "/zones?per_page=1");
  const id = z?.[0]?.account?.id;
  if (!id) throw new Error(tr("Não foi possível descobrir o ID da conta a partir das zonas."));
  return id;
}

const str = (v: unknown) => (v == null ? "" : typeof v === "string" ? v : String((v as any).name ?? (v as any).email ?? (v as any).id ?? JSON.stringify(v)));

export async function fetchAudit(env: Env, days = 3, limit = 100): Promise<{ account: string; entries: AuditEntry[] }> {
  const key = `${days}:${limit}`;
  if (cache && cache.key === key && Date.now() - cache.at < 300_000) return cache.data;
  const account = await accountId(env);
  const before = new Date(), since = new Date(Date.now() - days * 86400_000);
  const body = await cfFetchJson<any>(env,
    `/accounts/${account}/logs/audit?since=${encodeURIComponent(since.toISOString())}&before=${encodeURIComponent(before.toISOString())}&direction=desc&limit=${limit}`)
    .catch((e: Error) => {
      if (/403|9109|Unauthorized|permission/i.test(e.message)) throw new Error(tr("O token não tem permissão para ler o log de auditoria. Adicione Account Settings: Read (escopo da conta)."));
      throw e;
    });
  const raw: any[] = Array.isArray(body?.result) ? body.result : [];
  const entries: AuditEntry[] = raw.map((r) => {
    const action = str(r.action?.type ?? r.action?.description ?? r.action);
    const resource = [str(r.resource?.type), str(r.resource?.name ?? r.resource?.id)].filter(Boolean).join(" ");
    return {
      id: str(r.id), when: str(r.action?.time ?? r.when ?? r.time), actor: str(r.actor?.email ?? r.actor?.id ?? r.actor?.type),
      ip: r.actor?.ip ? str(r.actor.ip) : null, action, resource, zone: r.zone?.name ? str(r.zone.name) : null,
      result: r.action?.result != null ? str(r.action.result) : null, sensitive: SENSITIVE.test(`${action} ${resource}`),
    };
  });
  const data = { account, entries };
  cache = { at: Date.now(), key, data };
  return data;
}

/** Cron horário: avisa de ações realmente sensíveis (token, membros, MFA, cobrança…). Máx. 5 por execução. */
export async function runCfAuditChecks(env: Env): Promise<void> {
  try {
    const { entries } = await fetchAudit(env, 1, 100);
    const hot = entries.filter((e) => VERY_SENSITIVE.test(`${e.action} ${e.resource}`)).slice(0, 5);
    for (const e of hot) {
      await notify(env, { type: "cfaudit", dedupe: `cfaudit:${e.id || `${e.when}:${e.action}`}`, dedupeHours: 48,
        title: tr("Ação sensível na conta Cloudflare: {0}", [e.action]),
        lines: [
          [tr("Quem"), e.actor || "—"], ["IP", e.ip ?? "—"], [tr("Ação"), e.action || "—"], [tr("Recurso"), e.resource || "—"],
          ...(e.zone ? [[tr("Zona"), e.zone] as [string, string]] : []),
          [tr("Resultado"), e.result || "—"], [tr("Quando"), e.when],
        ],
        // Zona na entrada (ex. mudança de regra/DNS) linka pra lá; conta (tokens, membros, MFA, cobrança) linka pras Configurações.
        url: e.zone ? zoneLink(e.zone, "settings") : settingsLink(), linkLabel: e.zone ? tr("Ver configurações da zona") : tr("Ver configurações") });
    }
  } catch (e) { console.error("cfaudit:", (e as Error).message); }
}
