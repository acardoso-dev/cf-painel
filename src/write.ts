// Alterações na Cloudflare feitas pelo painel.
// Todas: papel de analista, zona liberada ao usuário, ALLOW_WRITE="true", limite por hora,
// validação por lista fechada e registro em audit_log (antes/depois/resultado).

import type { Env } from "./env";
import type { Principal } from "./authz";
import { cfWrite, writeStatus } from "./cf";
import { syncZoneConfig } from "./sync";
import { notifyAudit } from "./alerts";

const bad = (m: string) => Object.assign(new Error(m), { status: 400 });
const MAX_WRITES_PER_HOUR = 30;

// ------------------------------------------------------------------ catálogo do que pode ser editado

export const IP_MODES = ["block", "managed_challenge", "js_challenge", "challenge", "whitelist"] as const;
export const IP_TARGETS = ["ip", "ip_range", "asn", "country"] as const;
export const WAF_ACTIONS = ["block", "managed_challenge", "js_challenge", "challenge", "log"] as const;
/** Ações aceitas ao CRIAR regra (log é só Enterprise). */
export const WAF_CREATE_ACTIONS = ["block", "managed_challenge", "js_challenge", "challenge"] as const;
/** Campos do construtor de regras. Só o que está aqui vira expressão: nada de texto livre. */
export const WAF_FIELDS = {
  country: { label: "País", ops: ["in", "not_in"] },
  asn: { label: "ASN", ops: ["in", "not_in"] },
  ip: { label: "IP ou faixa", ops: ["in", "not_in"] },
  path: { label: "Caminho (URI)", ops: ["eq", "starts_with", "contains"] },
  method: { label: "Método HTTP", ops: ["in"] },
  host: { label: "Host", ops: ["in"] },
} as const;
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/** Configurações de zona editáveis e seus valores aceitos. */
export const SETTINGS: Record<string, { label: string; values?: string[]; hsts?: true; risky?: string[] }> = {
  security_level: { label: "Nível de segurança", values: ["essentially_off", "low", "medium", "high", "under_attack"], risky: ["under_attack", "essentially_off"] },
  ssl: { label: "Modo SSL/TLS", values: ["off", "flexible", "full", "strict"], risky: ["off", "flexible"] },
  min_tls_version: { label: "TLS mínimo", values: ["1.0", "1.1", "1.2", "1.3"], risky: ["1.3"] },
  tls_1_3: { label: "TLS 1.3", values: ["on", "off", "zrt"] },
  always_use_https: { label: "Sempre usar HTTPS", values: ["on", "off"] },
  automatic_https_rewrites: { label: "Reescrita automática para HTTPS", values: ["on", "off"] },
  browser_check: { label: "Verificação de integridade do navegador", values: ["on", "off"] },
  opportunistic_encryption: { label: "Criptografia oportunista", values: ["on", "off"] },
  security_header: { label: "HSTS", hsts: true },
};
const HSTS_AGES = [0, 2592000, 15552000, 31536000];

export function writeCatalog(env: Env) {
  return {
    ...writeStatus(env),
    maxPerHour: MAX_WRITES_PER_HOUR,
    ipModes: IP_MODES, ipTargets: IP_TARGETS, wafActions: WAF_ACTIONS,
    wafCreateActions: WAF_CREATE_ACTIONS, wafFields: WAF_FIELDS, methods: METHODS,
    settings: SETTINGS, hstsAges: HSTS_AGES,
  };
}

// ------------------------------------------------------------------ infraestrutura comum

async function guardWrite(env: Env, who: Principal) {
  if (env.ALLOW_WRITE !== "true") throw Object.assign(new Error("Edição na Cloudflare desligada (ALLOW_WRITE)."), { status: 403 });
  const since = new Date(Date.now() - 3600_000).toISOString();
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE actor = ? AND at >= ? AND action NOT LIKE 'config.%'")
    .bind(who.email, since).first<{ n: number }>();
  if ((r?.n ?? 0) >= MAX_WRITES_PER_HOUR) throw Object.assign(new Error(`Limite de ${MAX_WRITES_PER_HOUR} alterações por hora atingido.`), { status: 429 });
}

async function audit(env: Env, who: Principal | string, zoneId: string | null, action: string, target: string,
  before: unknown, after: unknown, result: string, incidentId?: number | null) {
  const actor = typeof who === "string" ? who : who.email;
  const at = new Date().toISOString();
  const stmts = [env.DB.prepare(
    "INSERT INTO audit_log (at, actor, zone_id, action, target, before, after, result, incident_id) VALUES (?,?,?,?,?,?,?,?,?)",
  ).bind(at, actor, zoneId, action, target.slice(0, 500), JSON.stringify(before ?? null), JSON.stringify(after ?? null), result.slice(0, 1000), incidentId ?? null)];
  if (incidentId) {
    stmts.push(env.DB.prepare("INSERT INTO incident_activity (incident_id, at, actor, type, text) VALUES (?,?,?,?,?)")
      .bind(incidentId, at, actor, "response", `${action} ${target}: ${result}`.slice(0, 2000)));
  }
  await env.DB.batch(stmts);
  await notifyAudit(env, actor, zoneId, action, target, result, { before, after, incidentId });
}

/** Executa a alteração, registra o resultado e atualiza a cópia local da configuração. */
async function run<T>(env: Env, who: Principal, zoneId: string, action: string, target: string,
  before: unknown, after: unknown, fn: () => Promise<T>, incidentId?: number | null): Promise<T> {
  await guardWrite(env, who);
  try {
    const out = await fn();
    await audit(env, who, zoneId, action, target, before, after, "ok", incidentId);
    try { await syncZoneConfig(env, zoneId); } catch (e) { console.error("resync após escrita:", (e as Error).message); }
    return out;
  } catch (e) {
    await audit(env, who, zoneId, action, target, before, after, `erro: ${(e as Error).message}`, incidentId).catch(() => {});
    throw e;
  }
}

/** Só aceita vincular a um incidente da mesma zona. */
async function incidentIn(env: Env, zoneId: string, raw: unknown): Promise<number | null> {
  const id = Number(raw);
  if (!Number.isInteger(id) || id <= 0) return null;
  const r = await env.DB.prepare("SELECT 1 FROM incidents WHERE id = ? AND zone_id = ?").bind(id, zoneId).first();
  return r ? id : null;
}

const allowlist = (env: Env) => (env.HUNT_ALLOWLIST ?? "").split(",").map((s) => s.trim()).filter(Boolean);

// ------------------------------------------------------------------ IP Access Rules

const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const V6 = /^[0-9a-fA-F:]{2,39}$/;

function validateTarget(target: string, value: string) {
  switch (target) {
    case "ip": if (V4.test(value) || (V6.test(value) && value.includes(":"))) return; break;
    case "ip_range": {
      const [ip, bits] = value.split("/");
      if (V4.test(ip) && ["16", "24"].includes(bits)) return;
      if (V6.test(ip) && ip.includes(":") && ["32", "48", "64"].includes(bits)) return;
      throw bad("Faixa inválida. A Cloudflare aceita /16 ou /24 (IPv4) e /32, /48 ou /64 (IPv6).");
    }
    case "asn": if (/^AS\d{1,10}$/.test(value)) return; throw bad("ASN no formato AS12345.");
    case "country": if (/^[A-Z]{2}$/.test(value) || value === "T1") return; throw bad("País com 2 letras (ex.: CN) ou T1 (Tor).");
  }
  throw bad("Valor inválido para o alvo escolhido.");
}

export async function createIpRule(env: Env, who: Principal, zoneId: string, body: any) {
  const mode = String(body.mode || "");
  const target = String(body.target || "");
  let value = String(body.value || "").trim();
  if (target === "asn" && /^\d+$/.test(value)) value = `AS${value}`;
  if (target === "country") value = value.toUpperCase();
  if (target === "asn") value = value.toUpperCase();
  if (!IP_MODES.includes(mode as any) || !IP_TARGETS.includes(target as any)) throw bad("Modo ou alvo inválido.");
  validateTarget(target, value);
  if (mode !== "whitelist" && target === "ip" && allowlist(env).includes(value)) {
    throw bad("Esse IP está na allowlist do hunting. Tire-o de lá antes de bloquear.");
  }
  const hours = body.expires_hours ? Number(body.expires_hours) : 0;
  if (hours && (!Number.isInteger(hours) || hours < 1 || hours > 24 * 90)) throw bad("Validade entre 1 hora e 90 dias.");
  const notes = `[painel ${who.email}] ${String(body.notes || "").slice(0, 400)}`.trim();
  const incidentId = await incidentIn(env, zoneId, body.incident_id);
  const after = { mode, target, value, notes, expires_hours: hours || null };

  const created = await run(env, who, zoneId, "ip_rule.create", `${target}:${value}`, null, after, () =>
    cfWrite<{ id: string }>(env, "POST", `/zones/${zoneId}/firewall/access_rules/rules`, { mode, configuration: { target, value }, notes }),
  incidentId);
  if (hours && created?.id) {
    await env.DB.prepare("INSERT OR REPLACE INTO ip_rule_expiry (zone_id, rule_id, expires_at, created_by) VALUES (?,?,?,?)")
      .bind(zoneId, created.id, new Date(Date.now() + hours * 3600_000).toISOString(), who.email).run();
  }
  return { ok: true, id: created?.id, message: hours ? `Regra criada; expira em ${hours} h.` : "Regra criada." };
}

export async function deleteIpRule(env: Env, who: Principal, zoneId: string, ruleId: string) {
  if (!/^[a-f0-9]{32}$/.test(ruleId)) throw bad("ID de regra inválido.");
  const before = await env.DB.prepare("SELECT mode, target, value, notes FROM ip_access_rules WHERE zone_id = ? AND id = ?")
    .bind(zoneId, ruleId).first();
  if (!before) throw Object.assign(new Error("Regra não encontrada nesta zona."), { status: 404 });
  await run(env, who, zoneId, "ip_rule.delete", `${(before as any).target}:${(before as any).value}`, before, null, () =>
    cfWrite(env, "DELETE", `/zones/${zoneId}/firewall/access_rules/rules/${ruleId}`));
  await env.DB.prepare("DELETE FROM ip_rule_expiry WHERE zone_id = ? AND rule_id = ?").bind(zoneId, ruleId).run();
  return { ok: true, message: "Regra removida." };
}

/** Cron: remove regras de IP vencidas criadas pelo painel. */
export async function expireIpRules(env: Env, max = 10) {
  if (env.ALLOW_WRITE !== "true") return 0;
  const rows = (await env.DB.prepare("SELECT zone_id, rule_id, created_by FROM ip_rule_expiry WHERE expires_at <= ? ORDER BY expires_at LIMIT ?")
    .bind(new Date().toISOString(), max).all<{ zone_id: string; rule_id: string; created_by: string }>()).results;
  let n = 0;
  for (const r of rows) {
    let result = "ok";
    try { await cfWrite(env, "DELETE", `/zones/${r.zone_id}/firewall/access_rules/rules/${r.rule_id}`); n++; }
    catch (e) {
      const msg = (e as Error).message;
      // Já apagada manualmente: só limpa o controle.
      if (!/10001|not found|404/i.test(msg)) result = `erro: ${msg}`;
    }
    await audit(env, "sistema (validade)", r.zone_id, "ip_rule.expire", r.rule_id, { created_by: r.created_by }, null, result);
    if (result === "ok") {
      await env.DB.batch([
        env.DB.prepare("DELETE FROM ip_rule_expiry WHERE zone_id = ? AND rule_id = ?").bind(r.zone_id, r.rule_id),
        env.DB.prepare("DELETE FROM ip_access_rules WHERE zone_id = ? AND id = ?").bind(r.zone_id, r.rule_id),
      ]);
    }
  }
  return n;
}

// ------------------------------------------------------------------ Regras do WAF (custom rules)

export async function updateWafRule(env: Env, who: Principal, zoneId: string, ruleId: string, body: any) {
  const rule = await env.DB.prepare(
    `SELECT r.*, s.kind FROM rules r JOIN rulesets s ON s.zone_id = r.zone_id AND s.id = r.ruleset_id
      WHERE r.zone_id = ? AND r.id = ?`).bind(zoneId, ruleId).first<any>();
  if (!rule) throw Object.assign(new Error("Regra não encontrada nesta zona."), { status: 404 });
  if (rule.phase !== "http_request_firewall_custom" || rule.kind !== "zone") {
    throw bad("Só regras customizadas do WAF desta zona podem ser editadas pelo painel.");
  }
  const enabled = body.enabled === undefined ? !!rule.enabled : !!body.enabled;
  let action = body.action === undefined ? rule.action : String(body.action);
  const changingAction = action !== rule.action;
  if (changingAction && !WAF_ACTIONS.includes(action)) throw bad("Ação não permitida pelo painel.");
  if (!changingAction && enabled === !!rule.enabled) return { ok: true, message: "Nada mudou." };

  const payload: Record<string, unknown> = {
    action, expression: rule.expression, description: rule.description ?? "", enabled,
  };
  if (rule.ref) payload.ref = rule.ref;
  // Parâmetros de ação só valem para a ação original (ex.: skip); ao trocar a ação, saem.
  if (!changingAction && rule.action_parameters) {
    try { payload.action_parameters = JSON.parse(rule.action_parameters); } catch { /* ignora */ }
  }
  const before = { action: rule.action, enabled: !!rule.enabled };
  const after = { action, enabled };
  await run(env, who, zoneId, "waf_rule.update", `${rule.description || ruleId}`, before, after, () =>
    cfWrite(env, "PATCH", `/zones/${zoneId}/rulesets/${rule.ruleset_id}/rules/${ruleId}`, payload),
  await incidentIn(env, zoneId, body.incident_id));
  return { ok: true, message: "Regra atualizada." };
}

// ------------------------------------------------------------------ Criar / remover regra personalizada do WAF

export interface WafCondition { field: keyof typeof WAF_FIELDS; op: string; values: string[] }

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
const PATH_RE = /^\/[A-Za-z0-9\-._~!$&'()*+,;=:@%\/]*$/;      // sem aspas nem contrabarra
const CONTAINS_RE = /^[A-Za-z0-9\-._~!$&()*+,;=:@%\/]{1,100}$/;

function ipValue(v: string): string {
  const [ip, bits] = v.split("/");
  const v4 = V4.test(ip), v6 = V6.test(ip) && ip.includes(":");
  if (!v4 && !v6) throw bad(`IP inválido: ${v.slice(0, 60)}`);
  if (bits !== undefined) {
    const n = Number(bits);
    if (!/^\d+$/.test(bits) || n > (v4 ? 32 : 128)) throw bad(`Máscara inválida: ${v.slice(0, 60)}`);
    if (n < (v4 ? 8 : 16)) throw bad("Faixa muito ampla para uma regra do painel (mínimo /8 em IPv4 e /16 em IPv6).");
  }
  return v;
}

/** Monta a expressão da Cloudflare a partir das condições validadas (AND entre condições, OR entre valores). */
export function buildExpression(conds: WafCondition[], action: string, protectedIps: string[]): string {
  if (!Array.isArray(conds) || conds.length < 1) throw bad("Inclua ao menos uma condição.");
  if (conds.length > 6) throw bad("No máximo 6 condições por regra.");
  const clauses: string[] = [];
  let broad = true;   // true enquanto nenhuma condição restringe o alvo
  for (const c of conds) {
    const def = (WAF_FIELDS as any)[c?.field];
    if (!def) throw bad("Campo não permitido.");
    if (!def.ops.includes(c.op)) throw bad(`Operador não permitido para ${def.label}.`);
    const raw = (Array.isArray(c.values) ? c.values : []).map((v) => String(v).trim()).filter(Boolean);
    if (!raw.length) throw bad(`${def.label}: informe um valor.`);
    if (raw.length > 20) throw bad(`${def.label}: no máximo 20 valores.`);
    const q = (s: string) => `"${s}"`;
    let clause: string;
    switch (c.field) {
      case "country": {
        const v = raw.map((x) => x.toUpperCase());
        if (v.some((x) => !/^[A-Z]{2}$/.test(x) && x !== "T1")) throw bad("País com 2 letras (ex.: CN) ou T1 (Tor).");
        clause = `ip.geoip.country in {${v.map(q).join(" ")}}`; break;
      }
      case "asn": {
        const v = raw.map((x) => x.toUpperCase().replace(/^AS/, ""));
        if (v.some((x) => !/^\d{1,10}$/.test(x))) throw bad("ASN no formato AS12345.");
        clause = `ip.geoip.asnum in {${v.join(" ")}}`; break;
      }
      case "ip": {
        const v = raw.map(ipValue);
        if (action !== "allow" && c.op === "in") {
          const hit = v.find((x) => protectedIps.includes(x));
          if (hit) throw bad(`O IP ${hit} está na allowlist do hunting. Tire-o de lá antes de bloquear.`);
        }
        clause = `ip.src in {${v.join(" ")}}`; break;
      }
      case "path": {
        if (raw.some((x) => x.length > 200)) throw bad("Caminho muito longo.");
        if (c.op === "eq" || c.op === "starts_with") {
          if (raw.some((x) => !PATH_RE.test(x))) throw bad("Caminho deve começar com / e não pode ter aspas ou contrabarra.");
          if (c.op === "starts_with" && raw.includes("/")) throw bad("starts_with \"/\" pegaria o site inteiro.");
        } else if (raw.some((x) => !CONTAINS_RE.test(x))) throw bad("Trecho do caminho com caracteres não permitidos.");
        const one = (x: string) => c.op === "eq" ? `http.request.uri.path eq ${q(x)}`
          : c.op === "starts_with" ? `starts_with(http.request.uri.path, ${q(x)})` : `http.request.uri.path contains ${q(x)}`;
        clause = raw.length === 1 ? one(raw[0]) : `(${raw.map(one).join(" or ")})`; break;
      }
      case "method": {
        const v = raw.map((x) => x.toUpperCase());
        if (v.some((x) => !METHODS.includes(x))) throw bad(`Métodos aceitos: ${METHODS.join(", ")}.`);
        clause = `http.request.method in {${v.map(q).join(" ")}}`; break;
      }
      case "host": {
        const v = raw.map((x) => x.toLowerCase());
        if (v.some((x) => !HOST_RE.test(x))) throw bad("Host inválido (ex.: app.exemplo.com).");
        clause = `http.host in {${v.map(q).join(" ")}}`; break;
      }
      default: throw bad("Campo não permitido.");
    }
    if (c.op === "not_in") clause = `not ${clause}`;
    else if (c.field !== "method") broad = false;       // só método não restringe quem é o alvo
    // "não está em X" bloqueia todo o resto: conta como amplo
    clauses.push(clause);
  }
  if (action !== "allow" && broad) throw bad("A regra ficaria ampla demais: acrescente uma condição que delimite o alvo (país, ASN, IP, caminho ou host).");
  // Bloquear/desafiar "tudo que não é X" sem outra restrição derruba o site para quase todos.
  if (conds.every((c) => c.op === "not_in") && action === "block") {
    throw bad("Bloquear tudo que NÃO está numa lista pode derrubar o site. Combine com outra condição ou use desafio.");
  }
  const expr = clauses.length === 1 ? clauses[0] : clauses.map((x) => `(${x})`).join(" and ");
  if (expr.length > 3500) throw bad("Expressão grande demais.");
  return expr;
}

const CUSTOM_PHASE = "http_request_firewall_custom";

export async function createWafRule(env: Env, who: Principal, zoneId: string, body: any) {
  const action = String(body.action || "");
  if (!WAF_CREATE_ACTIONS.includes(action as any)) throw bad("Ação não permitida ao criar regra.");
  const description = `[painel] ${String(body.description || "").replace(/[\r\n"]/g, " ").trim().slice(0, 120)}`.trim();
  if (description.length <= 9) throw bad("Dê uma descrição à regra.");
  const expression = buildExpression(body.conditions, action, allowlist(env));
  const first = body.position === "first";
  const enabled = body.enabled !== false;
  const rule: Record<string, unknown> = { action, expression, description, enabled };

  const rs = await env.DB.prepare("SELECT id FROM rulesets WHERE zone_id = ? AND phase = ? AND kind = 'zone'")
    .bind(zoneId, CUSTOM_PHASE).first<{ id: string }>();
  const after = { action, expression, description, enabled, position: first ? "primeira" : "última" };
  await run(env, who, zoneId, "waf_rule.create", description, null, after, () =>
    rs
      ? cfWrite(env, "POST", `/zones/${zoneId}/rulesets/${rs.id}/rules`, first ? { ...rule, position: { index: 1 } } : rule)
      : cfWrite(env, "PUT", `/zones/${zoneId}/rulesets/phases/${CUSTOM_PHASE}/entrypoint`, { rules: [rule] }),
  await incidentIn(env, zoneId, body.incident_id));
  return { ok: true, message: "Regra criada." };
}

export async function deleteWafRule(env: Env, who: Principal, zoneId: string, ruleId: string) {
  const rule = await env.DB.prepare(
    `SELECT r.*, s.kind FROM rules r JOIN rulesets s ON s.zone_id = r.zone_id AND s.id = r.ruleset_id
      WHERE r.zone_id = ? AND r.id = ?`).bind(zoneId, ruleId).first<any>();
  if (!rule) throw Object.assign(new Error("Regra não encontrada nesta zona."), { status: 404 });
  if (rule.phase !== CUSTOM_PHASE || rule.kind !== "zone") throw bad("Só regras customizadas do WAF desta zona podem ser removidas pelo painel.");
  const before = { action: rule.action, expression: rule.expression, description: rule.description, enabled: !!rule.enabled };
  await run(env, who, zoneId, "waf_rule.delete", `${rule.description || ruleId}`, before, null, () =>
    cfWrite(env, "DELETE", `/zones/${zoneId}/rulesets/${rule.ruleset_id}/rules/${ruleId}`));
  return { ok: true, message: "Regra removida." };
}

// ------------------------------------------------------------------ Configurações da zona

export async function updateSetting(env: Env, who: Principal, zoneId: string, settingId: string, body: any) {
  const def = SETTINGS[settingId];
  if (!def) throw bad("Essa configuração não é editável pelo painel.");
  const cur = await env.DB.prepare("SELECT value FROM zone_settings WHERE zone_id = ? AND setting_id = ?").bind(zoneId, settingId).first<{ value: string }>();
  let before: unknown = null;
  try { before = cur ? JSON.parse(cur.value) : null; } catch { before = cur?.value ?? null; }

  let value: unknown;
  if (def.hsts) {
    const h = body.value || {};
    const maxAge = Number(h.max_age);
    if (!HSTS_AGES.includes(maxAge)) throw bad("max_age deve ser 0, 30 dias, 180 dias ou 1 ano.");
    if (h.preload && maxAge < 31536000) throw bad("Preload exige max_age de 1 ano.");
    value = { strict_transport_security: {
      enabled: !!h.enabled, max_age: maxAge, include_subdomains: !!h.include_subdomains, preload: !!h.preload, nosniff: h.nosniff !== false,
    } };
  } else {
    value = String(body.value ?? "");
    if (!def.values!.includes(value as string)) throw bad(`Valor aceito: ${def.values!.join(", ")}.`);
  }
  await run(env, who, zoneId, "setting.update", settingId, before, value, () =>
    cfWrite(env, "PATCH", `/zones/${zoneId}/settings/${settingId}`, { value }));
  return { ok: true, message: `${def.label} atualizado.` };
}

// ------------------------------------------------------------------ DNS

const PROXY_TYPES = ["A", "AAAA", "CNAME"];
const EDIT_TYPES = ["A", "AAAA", "CNAME", "TXT"];
const TTLS = [1, 60, 120, 300, 600, 1800, 3600, 7200, 18000, 43200, 86400];

export async function updateDns(env: Env, who: Principal, zoneId: string, recordId: string, body: any) {
  if (!/^[a-f0-9]{32}$/.test(recordId)) throw bad("ID de registro inválido.");
  const rec = await env.DB.prepare("SELECT * FROM dns_records WHERE zone_id = ? AND id = ?").bind(zoneId, recordId).first<any>();
  if (!rec) throw Object.assign(new Error("Registro não encontrado nesta zona."), { status: 404 });
  if (!EDIT_TYPES.includes(rec.type)) throw bad(`Registros ${rec.type} não são editáveis pelo painel.`);

  const patch: Record<string, unknown> = {};
  if (body.proxied !== undefined) {
    if (!PROXY_TYPES.includes(rec.type)) throw bad("Proxy só vale para A, AAAA e CNAME.");
    patch.proxied = !!body.proxied;
  }
  if (body.content !== undefined) {
    const c = String(body.content).trim();
    if (rec.type === "A" && !V4.test(c)) throw bad("IPv4 inválido.");
    if (rec.type === "AAAA" && !(V6.test(c) && c.includes(":"))) throw bad("IPv6 inválido.");
    if (rec.type === "CNAME" && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\.?$/i.test(c)) throw bad("Nome de destino inválido.");
    if (rec.type === "TXT" && (c.length === 0 || c.length > 2048)) throw bad("TXT entre 1 e 2048 caracteres.");
    patch.content = c;
  }
  if (body.ttl !== undefined) {
    const t = Number(body.ttl);
    if (!TTLS.includes(t)) throw bad("TTL não permitido.");
    patch.ttl = t;
  }
  if (body.comment !== undefined) patch.comment = String(body.comment).slice(0, 100);
  if (!Object.keys(patch).length) return { ok: true, message: "Nada mudou." };

  const before = { content: rec.content, proxied: !!rec.proxied, ttl: rec.ttl, comment: rec.comment };
  await run(env, who, zoneId, "dns.update", `${rec.type} ${rec.name}`, before, patch, () =>
    cfWrite(env, "PATCH", `/zones/${zoneId}/dns_records/${recordId}`, patch));
  return { ok: true, message: "Registro atualizado." };
}

// ------------------------------------------------------------------ auditoria

export async function auditLog(env: Env, allowed: string[] | null, p: URLSearchParams) {
  const days = Math.min(Math.max(Number(p.get("days") || 30), 1), 365);
  const where = ["a.at >= ?"];
  const args: unknown[] = [new Date(Date.now() - days * 86400_000).toISOString()];
  if (allowed !== null) {
    where.push(`(a.zone_id IS NULL OR a.zone_id IN (${allowed.map(() => "?").join(",") || "''"}))`);
    args.push(...allowed);
  }
  const r = await env.DB.prepare(
    `SELECT a.*, z.name AS zone_name FROM audit_log a LEFT JOIN zones z ON z.id = a.zone_id
      WHERE ${where.join(" AND ")} ORDER BY a.at DESC LIMIT 300`).bind(...args).all();
  return r.results;
}
