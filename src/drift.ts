// Drift de configuração: compara o que estava no D1 com o que a Cloudflare devolveu agora, item a item,
// e registra o que mudou. Mudança sem registro correspondente na auditoria do painel = "externa".

import type { Env } from "./env";
import { notify, zoneLink } from "./alerts";
import { tr } from "./i18n";

export type Section = "dns" | "rules" | "iar" | "settings";
export interface Change { section: Section; kind: "added" | "changed" | "removed"; item: string; before: string | null; after: string | null }

const MAX_CHANGES_PER_SYNC = 60;
const PANEL_WINDOW_MIN = 70;
const ACTION_PREFIX: Record<Section, string> = { dns: "dns.%", rules: "waf_rule.%", iar: "ip_rule.%", settings: "setting.%" };
export const SECTION_PT: Record<Section, string> = { dns: "DNS", rules: tr("Regra do WAF"), iar: "IP Access Rule", settings: tr("Configuração da zona") };

const cut = (s: string, n = 240) => (s.length > n ? s.slice(0, n) + "…" : s);

/** chave → resumo legível (o resumo também é o que se compara). */
export type Items = Map<string, string>;

export function diffItems(section: Section, before: Items, after: Items): Change[] {
  const out: Change[] = [];
  for (const [k, v] of after) {
    const o = before.get(k);
    if (o === undefined) out.push({ section, kind: "added", item: k, before: null, after: v });
    else if (o !== v) out.push({ section, kind: "changed", item: k, before: o, after: v });
  }
  for (const [k, v] of before) if (!after.has(k)) out.push({ section, kind: "removed", item: k, before: v, after: null });
  return out;
}

/** Grava as mudanças e avisa (só as externas) nos canais de alerta. Nunca lança erro. */
export async function recordDrift(env: Env, zoneId: string, section: Section, before: Items, after: Items) {
  try {
    let changes = diffItems(section, before, after);
    if (!changes.length) return;
    const total = changes.length;
    changes = changes.slice(0, MAX_CHANGES_PER_SYNC);

    const since = new Date(Date.now() - PANEL_WINDOW_MIN * 60_000).toISOString();
    const viaPanel = !!(await env.DB.prepare(
      "SELECT 1 AS x FROM audit_log WHERE zone_id = ? AND action LIKE ? AND result = 'ok' AND at >= ? LIMIT 1",
    ).bind(zoneId, ACTION_PREFIX[section], since).first());
    const via = viaPanel ? "painel" : "externo";

    const at = new Date().toISOString();
    await env.DB.batch(changes.map((c) => env.DB.prepare(
      "INSERT INTO config_changes (at, zone_id, section, kind, item, before, after, via) VALUES (?,?,?,?,?,?,?,?)",
    ).bind(at, zoneId, section, c.kind, cut(c.item, 200), c.before === null ? null : cut(c.before), c.after === null ? null : cut(c.after), via)));

    if (via === "externo") {
      const zone = (await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>())?.name ?? zoneId;
      const KIND_PT = { added: tr("criado"), changed: tr("alterado"), removed: tr("removido") } as const;
      const SECTION_TAB: Record<Section, string> = { dns: "dns", rules: "rules", iar: "rules", settings: "settings" };
      await notify(env, {
        type: "drift",
        title: tr("Mudança fora do painel em {0}: {1}", [zone, SECTION_PT[section]]),
        lines: [
          [tr("Zona"), zone], [tr("Tipo"), SECTION_PT[section]], [tr("Itens"), `${total}`],
          ...(total > changes.length ? [[tr("Mostrando"), tr("{0} de {1}", [changes.length, total])] as [string, string]] : []),
          ...changes.slice(0, 5).map((c): [string, string] => [KIND_PT[c.kind], cut(c.after ?? c.before ?? c.item, 160)]),
        ],
        url: zoneLink(zone, SECTION_TAB[section]), linkLabel: tr("Ver {0}", [SECTION_PT[section]]),
      });
    }
  } catch (e) {
    console.error("drift:", (e as Error).message);
  }
}

// ---- leitura do estado atual (antes de a seção ser regravada) -------------------------------

export async function oldItems(env: Env, zoneId: string, section: Section): Promise<Items> {
  const m: Items = new Map();
  if (section === "dns") {
    const r = await env.DB.prepare("SELECT id, type, name, content, proxied, ttl FROM dns_records WHERE zone_id = ?").bind(zoneId).all<any>();
    for (const x of r.results) m.set(dnsKey(x), dnsSummary(x));
  } else if (section === "rules") {
    const r = await env.DB.prepare("SELECT id, phase, action, expression, enabled, description FROM rules WHERE zone_id = ?").bind(zoneId).all<any>();
    for (const x of r.results) m.set(ruleKey(x), ruleSummary(x));
  } else if (section === "iar") {
    const r = await env.DB.prepare("SELECT id, mode, target, value, notes FROM ip_access_rules WHERE zone_id = ?").bind(zoneId).all<any>();
    for (const x of r.results) m.set(x.id, iarSummary(x));
  } else {
    const r = await env.DB.prepare("SELECT setting_id, value FROM zone_settings WHERE zone_id = ?").bind(zoneId).all<any>();
    for (const x of r.results) {
      let v: unknown = x.value;
      try { v = JSON.parse(x.value); } catch { /* mantém texto */ }
      m.set(x.setting_id, settingSummary(x.setting_id, v));
    }
  }
  return m;
}

// ---- resumos (iguais para o que veio do D1 e para o que veio da API) -----------------------

export const dnsKey = (r: { id: string }) => r.id;
export const dnsSummary = (r: any) => `${r.type} ${r.name} → ${r.content} · proxy ${r.proxied ? tr("ligado") : tr("desligado")} · ttl ${r.ttl}`;
export const ruleKey = (r: { id: string }) => r.id;
export const ruleSummary = (r: any) =>
  `${r.description || r.id} · ${r.action ?? "?"} · ${r.enabled === 0 || r.enabled === false ? "desativada" : "ativa"} · ${r.expression ?? ""}`;
export const iarSummary = (r: any) => `${r.mode} ${r.target} ${r.value}`;
export const settingSummary = (id: string, value: unknown) => `${id} = ${typeof value === "string" ? value : JSON.stringify(value)}`;
