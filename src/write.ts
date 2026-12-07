// Alterações na Cloudflare feitas pelo painel.
// Todas: papel de analista, zona liberada ao usuário, ALLOW_WRITE="true", limite por hora,
// validação por lista fechada e registro em audit_log (antes/depois/resultado).

import { assertNotTrusted } from "./trusted";
import type { Env } from "./env";
import type { Principal } from "./authz";
import { cfWrite, writeStatus } from "./cf";
import { syncZoneConfig } from "./sync";
import { MODE_PT, notifyAudit } from "./alerts";
import { tr } from "./i18n";

const bad = (m: string) => Object.assign(new Error(m), { status: 400 });
const MAX_WRITES_PER_HOUR = 30;

// ------------------------------------------------------------------ catálogo do que pode ser editado

export const IP_MODES = ["block", "managed_challenge", "js_challenge", "challenge", "whitelist"] as const;
export const IP_TARGETS = ["ip", "ip_range", "asn", "country"] as const;
export const WAF_ACTIONS = ["block", "managed_challenge", "js_challenge", "challenge", "log"] as const;
/** Ações aceitas ao CRIAR regra (log é só Enterprise). */
export const WAF_CREATE_ACTIONS = ["block", "managed_challenge", "js_challenge", "challenge", "skip"] as const;
/** Recursos de segurança que a ação "ignorar" pode pular (lista fechada; managed rules do WAF ficam de fora). */
export const SKIP_PRODUCTS = ["bic", "hot", "rateLimit", "securityLevel", "uaBlock", "zoneLockdown"] as const;
type FieldKind = "list" | "text" | "bool";
const LIST_OPS = ["in", "not_in"], TEXT_OPS = ["eq", "ne", "contains", "not_contains", "starts_with", "ends_with"];
/** Campos do construtor de regras. Só o que está aqui vira expressão: nada de texto livre. */
export const WAF_FIELDS: Record<string, { label: string; kind: FieldKind; ops: string[]; needsName?: boolean; options?: string[] }> = {
  country: { label: tr("País"), kind: "list", ops: LIST_OPS },
  continent: { label: tr("Continente"), kind: "list", ops: LIST_OPS, options: ["AF", "AN", "AS", "EU", "NA", "OC", "SA", "T1"] },
  asn: { label: tr("ASN"), kind: "list", ops: LIST_OPS },
  ip: { label: tr("IP ou faixa"), kind: "list", ops: LIST_OPS },
  host: { label: tr("Nome do host"), kind: "list", ops: LIST_OPS },
  method: { label: tr("Método HTTP"), kind: "list", ops: LIST_OPS },
  http_version: { label: tr("Versão HTTP"), kind: "list", ops: LIST_OPS, options: ["HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/3"] },
  path: { label: tr("Caminho (URI)"), kind: "text", ops: TEXT_OPS },
  full_uri: { label: tr("URI completo"), kind: "text", ops: TEXT_OPS },
  query: { label: tr("Query string"), kind: "text", ops: TEXT_OPS },
  user_agent: { label: tr("Agente do usuário"), kind: "text", ops: TEXT_OPS },
  referer: { label: tr("Referer"), kind: "text", ops: TEXT_OPS },
  header: { label: tr("Cabeçalho"), kind: "text", ops: TEXT_OPS, needsName: true },
  cookie: { label: tr("Valor de cookie"), kind: "text", ops: TEXT_OPS, needsName: true },
  ssl: { label: tr("SSL/HTTPS"), kind: "bool", ops: ["is"] },
  known_bots: { label: tr("Bots conhecidos"), kind: "bool", ops: ["is"] },
};
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

/** Configurações de zona editáveis e seus valores aceitos. */
export const SETTINGS: Record<string, { label: string; values?: string[]; hsts?: true; risky?: string[] }> = {
  security_level: { label: tr("Nível de segurança"), values: ["essentially_off", "low", "medium", "high", "under_attack"], risky: ["under_attack", "essentially_off"] },
  ssl: { label: tr("Modo SSL/TLS"), values: ["off", "flexible", "full", "strict"], risky: ["off", "flexible"] },
  min_tls_version: { label: tr("TLS mínimo"), values: ["1.0", "1.1", "1.2", "1.3"], risky: ["1.3"] },
  tls_1_3: { label: tr("TLS 1.3"), values: ["on", "off", "zrt"] },
  always_use_https: { label: tr("Sempre usar HTTPS"), values: ["on", "off"] },
  automatic_https_rewrites: { label: tr("Reescrita automática para HTTPS"), values: ["on", "off"] },
  browser_check: { label: tr("Verificação de integridade do navegador"), values: ["on", "off"] },
  opportunistic_encryption: { label: tr("Criptografia oportunista"), values: ["on", "off"] },
  security_header: { label: tr("HSTS"), hsts: true },
};
const HSTS_AGES = [0, 2592000, 15552000, 31536000];

export function writeCatalog(env: Env) {
  return {
    ...writeStatus(env),
    maxPerHour: MAX_WRITES_PER_HOUR,
    ipModes: IP_MODES, ipTargets: IP_TARGETS, wafActions: WAF_ACTIONS,
    wafCreateActions: WAF_CREATE_ACTIONS, wafFields: WAF_FIELDS, methods: METHODS, skipProducts: SKIP_PRODUCTS,
    settings: SETTINGS, hstsAges: HSTS_AGES,
  };
}

// ------------------------------------------------------------------ infraestrutura comum

/** Minutos de login recente exigidos para ações de alto risco (RISKY_LOGIN_MINUTES; 0 desliga). */
function riskyLoginMinutes(env: Env) {
  const n = Number(env.RISKY_LOGIN_MINUTES ?? 15);
  return Number.isFinite(n) && n >= 0 ? n : 15;
}

/**
 * Ações que desligam defesa ou desviam tráfego exigem login no Access feito há pouco (iat do token).
 * Um cookie roubado e antigo não basta. O Access só renova o iat com um login novo.
 */
export function requireRecentLogin(env: Env, who: Principal, what: string) {
  const min = riskyLoginMinutes(env);
  if (!min || who.dev) return;
  if (Date.now() - who.sessionStart > min * 60_000) {
    throw Object.assign(new Error(tr("Ação de alto risco ({0}): saia e entre de novo no Access (login com menos de {1} min).", [what, min])), { status: 403 });
  }
}

/** Valores de configuração que enfraquecem a zona (verificado no servidor, não só na tela). */
export function isRiskySetting(id: string, value: unknown): boolean {
  const v = String(value);
  return (id === "ssl" && (v === "off" || v === "flexible")) ||
    (id === "security_level" && v === "essentially_off") ||
    (id === "min_tls_version" && (v === "1.0" || v === "1.1")) ||
    (id === "tls_1_3" && v === "off") ||
    (id === "always_use_https" && v === "off");
}

async function guardWrite(env: Env, who: Principal) {
  if (env.ALLOW_WRITE !== "true") throw Object.assign(new Error(tr("Edição na Cloudflare desligada (ALLOW_WRITE).")), { status: 403 });
  const since = new Date(Date.now() - 3600_000).toISOString();
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM audit_log WHERE actor = ? AND at >= ? AND action NOT LIKE 'config.%' AND action NOT LIKE 'report.%'")
    .bind(who.email, since).first<{ n: number }>();
  if ((r?.n ?? 0) >= MAX_WRITES_PER_HOUR) throw Object.assign(new Error(tr("Limite de {0} alterações por hora atingido.", [MAX_WRITES_PER_HOUR])), { status: 429 });
}

export async function audit(env: Env, who: Principal | string, zoneId: string | null, action: string, target: string,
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
    await audit(env, who, zoneId, action, target, before, after, tr("erro: {0}", [(e as Error).message]), incidentId).catch(() => {});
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
      throw bad(tr("Faixa inválida. A Cloudflare aceita /16 ou /24 (IPv4) e /32, /48 ou /64 (IPv6)."));
    }
    case "asn": if (/^AS\d{1,10}$/.test(value)) return; throw bad("ASN no formato AS12345.");
    case "country": if (/^[A-Z]{2}$/.test(value) || value === "T1") return; throw bad(tr("País com 2 letras (ex.: CN) ou T1 (Tor)."));
  }
  throw bad(tr("Valor inválido para o alvo escolhido."));
}

// A Cloudflare aceita uma só regra por valor na zona e recusa a segunda com o código 10009.
const DUPLICATE_RULE = /\b10009:/;
const duplicateRule = (value: string, mode?: string) => bad(mode
  ? tr("Já existe uma regra de IP para {0} nesta zona, no modo {1}. Para mudar, edite ou remova essa regra.", [value, MODE_PT[mode] || mode])
  : tr("Já existe uma regra de IP para {0} nesta zona. Para mudar, edite ou remova essa regra.", [value]));

/** Recusa antes de chamar a Cloudflare quando a cópia sincronizada já tem regra da zona para o valor.
 *  Regras da conta ficam de fora: uma regra da zona pode sobrepor a da conta. */
async function assertNoIpRule(env: Env, zoneId: string, value: string) {
  const r = await env.DB.prepare("SELECT mode FROM ip_access_rules WHERE zone_id = ? AND value = ? COLLATE NOCASE AND COALESCE(scope, 'zone') = 'zone' LIMIT 1")
    .bind(zoneId, value).first<{ mode: string }>();
  if (r) throw duplicateRule(value, r.mode);
}

export async function createIpRule(env: Env, who: Principal, zoneId: string, body: any) {
  const mode = String(body.mode || "");
  const target = String(body.target || "");
  let value = String(body.value || "").trim();
  if (target === "asn" && /^\d+$/.test(value)) value = `AS${value}`;
  if (target === "country") value = value.toUpperCase();
  if (target === "asn") value = value.toUpperCase();
  if (!IP_MODES.includes(mode as any) || !IP_TARGETS.includes(target as any)) throw bad(tr("Modo ou alvo inválido."));
  validateTarget(target, value);
  if (mode === "whitelist") {
    // Liberar um país ou ASN inteiro abre um buraco no WAF: só IP ou faixa pequena.
    if (target !== "ip" && target !== "ip_range") throw bad(tr("Liberação (allowlist) só vale para IP ou faixa de IP."));
    requireRecentLogin(env, who, tr("liberação de IP"));
  } else await assertNotTrusted(env, target, value);
  await assertNoIpRule(env, zoneId, value);
  const hours = body.expires_hours ? Number(body.expires_hours) : 0;
  if (hours && (!Number.isInteger(hours) || hours < 1 || hours > 24 * 90)) throw bad(tr("Validade entre 1 hora e 90 dias."));
  const notes = tr("[painel {0}] {1}", [who.email, String(body.notes || "").slice(0, 400)]).trim();
  const incidentId = await incidentIn(env, zoneId, body.incident_id);
  const after = { mode, target, value, notes, expires_hours: hours || null };

  // A cópia sincronizada atrasa até o próximo cron: o 10009 da Cloudflare ainda chega, e vira a mesma mensagem.
  const created = await run(env, who, zoneId, "ip_rule.create", `${target}:${value}`, null, after, () =>
    cfWrite<{ id: string }>(env, "POST", `/zones/${zoneId}/firewall/access_rules/rules`, { mode, configuration: { target, value }, notes })
      .catch((e: Error) => { throw DUPLICATE_RULE.test(e.message) ? duplicateRule(value) : e; }),
  incidentId);
  if (hours && created?.id) {
    await env.DB.prepare("INSERT OR REPLACE INTO ip_rule_expiry (zone_id, rule_id, expires_at, created_by) VALUES (?,?,?,?)")
      .bind(zoneId, created.id, new Date(Date.now() + hours * 3600_000).toISOString(), who.email).run();
  }
  return { ok: true, id: created?.id, message: hours ? tr("Regra criada; expira em {0} h.", [hours]) : tr("Regra criada.") };
}

/** Bloqueio em lote dos IPs de um incidente. dry_run = só mostra o plano (nada é enviado à Cloudflare). */
export async function bulkIpRules(env: Env, who: Principal, zoneId: string, body: any) {
  const ips = [...new Set((Array.isArray(body.ips) ? body.ips : []).map((x: unknown) => String(x).trim()).filter(Boolean))] as string[];
  if (ips.length === 0) throw bad(tr("Informe ao menos um IP."));
  if (ips.length > 25) throw bad(tr("No máximo 25 IPs por lote."));
  const mode = String(body.mode || "block");
  const existing = new Set((await env.DB.prepare("SELECT value FROM ip_access_rules WHERE zone_id = ? AND target = 'ip'").bind(zoneId).all<{ value: string }>()).results.map((r) => r.value));
  const plan: { ip: string; status: "ok" | "exists" | "trusted" | "invalid"; reason?: string }[] = [];
  for (const ip of ips) {
    try {
      validateTarget("ip", ip);
      if (existing.has(ip)) { plan.push({ ip, status: "exists", reason: tr("já existe uma regra para este IP") }); continue; }
      if (mode !== "whitelist") await assertNotTrusted(env, "ip", ip);
      plan.push({ ip, status: "ok" });
    } catch (e) {
      const msg = (e as Error).message;
      plan.push({ ip, status: /confi/i.test(msg) ? "trusted" : "invalid", reason: msg });
    }
  }
  if (body.dry_run) return { ok: true, dry_run: true, plan, message: tr("{0} de {1} IPs seriam bloqueados.", [plan.filter((p) => p.status === "ok").length, plan.length]) };
  let done = 0; const failed: string[] = [];
  for (const p of plan.filter((x) => x.status === "ok")) {
    try { await createIpRule(env, who, zoneId, { ...body, mode, target: "ip", value: p.ip, dry_run: undefined }); done++; }
    catch (e) { failed.push(`${p.ip}: ${(e as Error).message}`); }
  }
  return { ok: failed.length === 0, plan, failed, message: tr("{0} regra(s) criada(s){1}.", [done, failed.length ? tr(", {0} com erro", [failed.length]) : ""]) };
}

export async function deleteIpRule(env: Env, who: Principal, zoneId: string, ruleId: string) {
  if (!/^[a-f0-9]{32}$/.test(ruleId)) throw bad(tr("ID de regra inválido."));
  const before = await env.DB.prepare("SELECT mode, target, value, notes FROM ip_access_rules WHERE zone_id = ? AND id = ?")
    .bind(zoneId, ruleId).first();
  if (!before) throw Object.assign(new Error(tr("Regra não encontrada nesta zona.")), { status: 404 });
  await run(env, who, zoneId, "ip_rule.delete", `${(before as any).target}:${(before as any).value}`, before, null, () =>
    cfWrite(env, "DELETE", `/zones/${zoneId}/firewall/access_rules/rules/${ruleId}`));
  await env.DB.prepare("DELETE FROM ip_rule_expiry WHERE zone_id = ? AND rule_id = ?").bind(zoneId, ruleId).run();
  return { ok: true, message: tr("Regra removida.") };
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
      if (!/10001|not found|404/i.test(msg)) result = tr("erro: {0}", [msg]);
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
  if (!rule) throw Object.assign(new Error(tr("Regra não encontrada nesta zona.")), { status: 404 });
  if (rule.phase !== "http_request_firewall_custom" || rule.kind !== "zone") {
    throw bad(tr("Só regras customizadas do WAF desta zona podem ser editadas pelo painel."));
  }
  const enabled = body.enabled === undefined ? !!rule.enabled : !!body.enabled;
  let action = body.action === undefined ? rule.action : String(body.action);
  const changingAction = action !== rule.action;
  if (changingAction && !WAF_ACTIONS.includes(action)) throw bad(tr("Ação não permitida pelo painel."));
  if (!changingAction && enabled === !!rule.enabled) return { ok: true, message: tr("Nada mudou.") };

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
  return { ok: true, message: tr("Regra atualizada.") };
}

// ------------------------------------------------------------------ Criar / remover regra personalizada do WAF

export interface WafCondition { field: string; op: string; values: string[]; name?: string; join?: "and" | "or" }

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;
const PATH_RE = /^\/[A-Za-z0-9\-._~!$&'()*+,;=:@%\/]*$/;      // sem aspas nem contrabarra
/** Texto livre de valor: sem aspas, contrabarra nem caracteres de controle (impede escapar da string da expressão). */
const SAFE_TEXT = /^[^"\\\u0000-\u001f\u007f]{1,200}$/;
const NAME_RE = /^[A-Za-z0-9_-]{1,60}$/;

function ipValue(v: string): string {
  const [ip, bits] = v.split("/");
  const v4 = V4.test(ip), v6 = V6.test(ip) && ip.includes(":");
  if (!v4 && !v6) throw bad(tr("IP inválido: {0}", [v.slice(0, 60)]));
  if (bits !== undefined) {
    const n = Number(bits);
    if (!/^\d+$/.test(bits) || n > (v4 ? 32 : 128)) throw bad(tr("Máscara inválida: {0}", [v.slice(0, 60)]));
    if (n < (v4 ? 8 : 16)) throw bad(tr("Faixa muito ampla para uma regra do painel (mínimo /8 em IPv4 e /16 em IPv6)."));
  }
  return v;
}

const q = (s: string) => `"${s}"`;
const NEGATIVE = new Set(["not_in", "ne", "not_contains"]);

/** Uma condição vira uma cláusula da linguagem de regras da Cloudflare. */
function clauseOf(c: WafCondition, def: (typeof WAF_FIELDS)[string], raw: string[], action: string): string {
  const neg = NEGATIVE.has(c.op);
  if (def.kind === "bool") {
    const v = raw[0].toLowerCase();
    if (raw.length !== 1 || !["true", "false", "sim", "nao", tr("não")].includes(v)) throw bad(tr("{0}: escolha sim ou não.", [def.label]));
    const yes = v === "true" || v === "sim";
    const f = c.field === "ssl" ? "ssl" : "cf.client.bot";
    return yes ? f : `not ${f}`;
  }
  if (def.kind === "list") {
    let v: string[];
    let f: string;
    let quote = true;
    switch (c.field) {
      case "country": v = raw.map((x) => x.toUpperCase()); if (v.some((x) => !/^[A-Z]{2}$/.test(x) && x !== "T1")) throw bad(tr("País com 2 letras (ex.: CN) ou T1 (Tor).")); f = "ip.src.country"; break;
      case "continent": v = raw.map((x) => x.toUpperCase()); if (v.some((x) => !def.options!.includes(x))) throw bad(`Continente: ${def.options!.join(", ")}.`); f = "ip.src.continent"; break;
      case "asn": v = raw.map((x) => x.toUpperCase().replace(/^AS/, "")); if (v.some((x) => !/^\d{1,10}$/.test(x))) throw bad("ASN no formato AS12345."); f = "ip.src.asnum"; quote = false; break;
      case "ip": {
        v = raw.map(ipValue);
        f = "ip.src"; quote = false; break;
      }
      case "host": v = raw.map((x) => x.toLowerCase()); if (v.some((x) => !HOST_RE.test(x))) throw bad(tr("Host inválido (ex.: app.exemplo.com).")); f = "http.host"; break;
      case "method": v = raw.map((x) => x.toUpperCase()); if (v.some((x) => !METHODS.includes(x))) throw bad(tr("Métodos aceitos: {0}.", [METHODS.join(", ")])); f = "http.request.method"; break;
      case "http_version": v = raw.map((x) => x.toUpperCase()); if (v.some((x) => !def.options!.includes(x))) throw bad(tr("Versões aceitas: {0}.", [def.options!.join(", ")])); f = "http.request.version"; break;
      default: throw bad(tr("Campo não permitido."));
    }
    const set = `${f} in {${v.map((x) => (quote ? q(x) : x)).join(" ")}}`;
    return neg ? `not ${set}` : set;
  }
  // texto: valores em OU (operador positivo) ou E (operador negativo)
  let sel: (op: string, val: string) => string;
  const fn = (op: string, left: string, val: string) =>
    op === "eq" ? `${left} eq ${q(val)}` : op === "ne" ? `${left} ne ${q(val)}` :
    op === "contains" ? `${left} contains ${q(val)}` : op === "not_contains" ? `not ${left} contains ${q(val)}` :
    op === "starts_with" ? `starts_with(${left}, ${q(val)})` : `ends_with(${left}, ${q(val)})`;
  const left: Record<string, string> = {
    path: "http.request.uri.path", full_uri: "http.request.full_uri", query: "http.request.uri.query",
    user_agent: "http.user_agent", referer: "http.referer",
  };
  if (c.field === "header" || c.field === "cookie") {
    const name = String(c.name ?? "").trim();
    if (!NAME_RE.test(name)) throw bad(tr("{0}: informe o nome (letras, números, - e _).", [def.label]));
    const coll = c.field === "header" ? `http.request.headers[${q(name.toLowerCase())}]` : `http.request.cookies[${q(name)}]`;
    // any(): vale se algum valor da lista casar. Operadores negativos: nenhum valor pode casar.
    sel = (op, val) => NEGATIVE.has(op)
      ? `not any(${fn(op === "ne" ? "eq" : "contains", `${coll}[*]`, val)})`
      : `any(${fn(op, `${coll}[*]`, val)})`;
  } else {
    const l = left[c.field];
    if (!l) throw bad(tr("Campo não permitido."));
    sel = (op, val) => fn(op, l, val);
  }
  for (const x of raw) {
    if (!SAFE_TEXT.test(x)) throw bad(tr("{0}: valor com aspas, contrabarra ou caractere de controle não é aceito.", [def.label]));
    if (c.field === "path" && (c.op === "eq" || c.op === "starts_with") && !PATH_RE.test(x)) throw bad(tr("Caminho deve começar com / e não pode ter aspas ou contrabarra."));
    if (c.field === "path" && c.op === "starts_with" && x === "/") throw bad("starts_with \"/\" pegaria o site inteiro.");
    if (c.op === "contains" && x.length < 2) throw bad(tr("{0}: use ao menos 2 caracteres em \"contém\".", [def.label]));
  }
  const parts = raw.map((x) => sel(c.op, x));
  if (parts.length === 1) return parts[0];
  return `(${parts.join(neg ? " and " : " or ")})`;
}

/**
 * Monta a expressão a partir das condições validadas.
 * Cada condição tem "join" ("and" por padrão) em relação à anterior; "or" começa um novo grupo (E vale mais que OU, como no painel da Cloudflare).
 */
export function buildExpression(conds: WafCondition[], action: string): string {
  if (!Array.isArray(conds) || conds.length < 1) throw bad(tr("Inclua ao menos uma condição."));
  if (conds.length > 10) throw bad(tr("No máximo 10 condições por regra."));
  const groups: { clauses: string[]; narrow: boolean; allNegative: boolean }[] = [];
  conds.forEach((c, i) => {
    const def = WAF_FIELDS[c?.field];
    if (!def) throw bad(tr("Campo não permitido."));
    if (!def.ops.includes(c.op)) throw bad(tr("Operador não permitido para {0}.", [def.label]));
    const raw = (Array.isArray(c.values) ? c.values : []).map((v) => String(v).trim()).filter(Boolean);
    if (!raw.length) throw bad(`${def.label}: informe um valor.`);
    if (raw.length > 20) throw bad(tr("{0}: no máximo 20 valores.", [def.label]));
    const clause = clauseOf(c, def, raw, action);
    if (i === 0 || c.join === "or") groups.push({ clauses: [], narrow: false, allNegative: true });
    const g = groups[groups.length - 1];
    g.clauses.push(clause);
    // só condição positiva que identifica o alvo estreita a regra (método, SSL e versão HTTP não identificam; "não é X" pega todo o resto)
    if (!NEGATIVE.has(c.op) && !["method", "ssl", "http_version"].includes(c.field)) g.narrow = true;
    if (!NEGATIVE.has(c.op)) g.allNegative = false;
  });
  if (groups.some((g) => !g.narrow)) {
    throw bad(tr("A regra ficaria ampla demais: cada grupo (separado por OU) precisa de uma condição que delimite o alvo (país, ASN, IP, caminho, host…)."));
  }
  // Bloquear/desafiar "tudo que não é X" sem outra restrição derruba o site para quase todos.
  if (action === "block" && groups.some((g) => g.allNegative)) {
    throw bad(tr("Bloquear tudo que NÃO está numa lista pode derrubar o site. Combine com outra condição ou use desafio."));
  }
  const wrap = (x: string) => (x.startsWith("(") && closesAtEnd(x) ? x : `(${x})`);
  const g1 = (g: { clauses: string[] }) => (g.clauses.length === 1 ? g.clauses[0] : g.clauses.map(wrap).join(" and "));
  const expr = groups.length === 1 ? g1(groups[0]) : groups.map((g) => (g.clauses.length === 1 ? g.clauses[0] : `(${g1(g)})`)).join(" or ");
  if (expr.length > 3500) throw bad(tr("Expressão grande demais."));
  return expr;
}

/** true quando o parêntese que abre na posição 0 só fecha no último caractere. */
function closesAtEnd(x: string): boolean {
  let d = 0, inStr = false;
  for (let i = 0; i < x.length; i++) {
    const ch = x[i];
    if (ch === '"') inStr = !inStr;
    if (inStr) continue;
    if (ch === "(") d++;
    else if (ch === ")") { d--; if (d === 0) return i === x.length - 1; }
  }
  return false;
}

/** Parâmetros da ação "ignorar" (lista fechada). */
function skipParams(body: any): Record<string, unknown> {
  const sk = body?.skip ?? {};
  const products = (Array.isArray(sk.products) ? sk.products : []).map(String);
  if (products.some((x: string) => !(SKIP_PRODUCTS as readonly string[]).includes(x))) throw bad(tr("Recurso de segurança não permitido em \"ignorar\"."));
  const out: Record<string, unknown> = {};
  if (sk.current) out.ruleset = "current";
  if (products.length) out.products = [...new Set(products)];
  if (!Object.keys(out).length) throw bad(tr("Em \"ignorar\", escolha o que pular: as demais regras personalizadas e/ou recursos de segurança."));
  return out;
}

const CUSTOM_PHASE = "http_request_firewall_custom";

/** Valida o pedido e monta a regra (sem gravar nada). Usado na criação e na pré-visualização. */
function wafRuleFromBody(env: Env, body: any) {
  const action = String(body.action || "");
  if (!WAF_CREATE_ACTIONS.includes(action as any)) throw bad(tr("Ação não permitida ao criar regra."));
  const description = tr("[painel] {0}", [String(body.description || "").replace(/[\r\n"]/g, " ").trim().slice(0, 120)]).trim();
  if (description.length <= 9) throw bad(tr("Dê uma descrição à regra."));
  const expression = buildExpression(body.conditions, action);
  const first = body.position === "first";
  const enabled = body.enabled !== false;
  const rule: Record<string, unknown> = { action, expression, description, enabled };
  if (action === "skip") rule.action_parameters = skipParams(body);
  return { rule, first, enabled, action, expression, description };
}

/** Pré-visualização: mostra a expressão e a chamada à API que seriam usadas, sem alterar nada. */
export async function previewWafRule(env: Env, _who: Principal, zoneId: string, body: any) {
  const { rule, first } = wafRuleFromBody(env, body);
  const rs = await env.DB.prepare("SELECT id FROM rulesets WHERE zone_id = ? AND phase = ? AND kind = 'zone'")
    .bind(zoneId, CUSTOM_PHASE).first<{ id: string }>();
  const payload = first ? { ...rule, position: { index: 1 } } : rule;
  return {
    expression: rule.expression,
    api: rs
      ? { method: "POST", path: `/zones/${zoneId}/rulesets/${rs.id}/rules`, body: payload }
      : { method: "PUT", path: `/zones/${zoneId}/rulesets/phases/${CUSTOM_PHASE}/entrypoint`, body: { rules: [rule] } },
  };
}

export async function createWafRule(env: Env, who: Principal, zoneId: string, body: any) {
  const { rule, first, enabled, action, expression, description } = wafRuleFromBody(env, body);
  if (action === "skip") {
    // "Ignorar" desliga defesas: exige condição de IP ou host (nunca só cabeçalho/UA, que o atacante controla).
    const fields = (Array.isArray(body.conditions) ? body.conditions : []).map((c: any) => String(c?.field));
    if (!fields.some((f: string) => f === "ip" || f === "host")) throw bad(tr("Regra \"ignorar\" exige ao menos uma condição de IP ou de host."));
    requireRecentLogin(env, who, tr("regra ignorar"));
  }
  const rs = await env.DB.prepare("SELECT id FROM rulesets WHERE zone_id = ? AND phase = ? AND kind = 'zone'")
    .bind(zoneId, CUSTOM_PHASE).first<{ id: string }>();
  const after = { action, expression, description, enabled, position: first ? "primeira" : tr("última"), ...(rule.action_parameters ? { parametros: rule.action_parameters } : {}) };
  await run(env, who, zoneId, "waf_rule.create", description, null, after, () =>
    rs
      ? cfWrite(env, "POST", `/zones/${zoneId}/rulesets/${rs.id}/rules`, first ? { ...rule, position: { index: 1 } } : rule)
      : cfWrite(env, "PUT", `/zones/${zoneId}/rulesets/phases/${CUSTOM_PHASE}/entrypoint`, { rules: [rule] }),
  await incidentIn(env, zoneId, body.incident_id));
  return { ok: true, message: tr("Regra criada.") };
}

export async function deleteWafRule(env: Env, who: Principal, zoneId: string, ruleId: string) {
  const rule = await env.DB.prepare(
    `SELECT r.*, s.kind FROM rules r JOIN rulesets s ON s.zone_id = r.zone_id AND s.id = r.ruleset_id
      WHERE r.zone_id = ? AND r.id = ?`).bind(zoneId, ruleId).first<any>();
  if (!rule) throw Object.assign(new Error(tr("Regra não encontrada nesta zona.")), { status: 404 });
  if (rule.phase !== CUSTOM_PHASE || rule.kind !== "zone") throw bad(tr("Só regras customizadas do WAF desta zona podem ser removidas pelo painel."));
  const before = { action: rule.action, expression: rule.expression, description: rule.description, enabled: !!rule.enabled };
  await run(env, who, zoneId, "waf_rule.delete", `${rule.description || ruleId}`, before, null, () =>
    cfWrite(env, "DELETE", `/zones/${zoneId}/rulesets/${rule.ruleset_id}/rules/${ruleId}`));
  return { ok: true, message: tr("Regra removida.") };
}

// ------------------------------------------------------------------ Configurações da zona

export async function updateSetting(env: Env, who: Principal, zoneId: string, settingId: string, body: any) {
  const def = SETTINGS[settingId];
  if (!def) throw bad(tr("Essa configuração não é editável pelo painel."));
  const cur = await env.DB.prepare("SELECT value FROM zone_settings WHERE zone_id = ? AND setting_id = ?").bind(zoneId, settingId).first<{ value: string }>();
  let before: unknown = null;
  try { before = cur ? JSON.parse(cur.value) : null; } catch { before = cur?.value ?? null; }

  let value: unknown;
  if (def.hsts) {
    const h = body.value || {};
    const maxAge = Number(h.max_age);
    if (!HSTS_AGES.includes(maxAge)) throw bad(tr("max_age deve ser 0, 30 dias, 180 dias ou 1 ano."));
    if (h.preload && maxAge < 31536000) throw bad("Preload exige max_age de 1 ano.");
    value = { strict_transport_security: {
      enabled: !!h.enabled, max_age: maxAge, include_subdomains: !!h.include_subdomains, preload: !!h.preload, nosniff: h.nosniff !== false,
    } };
  } else {
    value = String(body.value ?? "");
    if (!def.values!.includes(value as string)) throw bad(`Valor aceito: ${def.values!.join(", ")}.`);
  }
  if (isRiskySetting(settingId, value)) requireRecentLogin(env, who, tr("enfraquecer {0}", [def.label]));
  await run(env, who, zoneId, "setting.update", settingId, before, value, () =>
    cfWrite(env, "PATCH", `/zones/${zoneId}/settings/${settingId}`, { value }));
  return { ok: true, message: tr("{0} atualizado.", [def.label]) };
}

// ------------------------------------------------------------------ DNS

const PROXY_TYPES = ["A", "AAAA", "CNAME"];
const EDIT_TYPES = ["A", "AAAA", "CNAME", "TXT"];
const TTLS = [1, 60, 120, 300, 600, 1800, 3600, 7200, 18000, 43200, 86400];

export async function updateDns(env: Env, who: Principal, zoneId: string, recordId: string, body: any) {
  if (!/^[a-f0-9]{32}$/.test(recordId)) throw bad(tr("ID de registro inválido."));
  const rec = await env.DB.prepare("SELECT * FROM dns_records WHERE zone_id = ? AND id = ?").bind(zoneId, recordId).first<any>();
  if (!rec) throw Object.assign(new Error(tr("Registro não encontrado nesta zona.")), { status: 404 });
  if (!EDIT_TYPES.includes(rec.type)) throw bad(tr("Registros {0} não são editáveis pelo painel.", [rec.type]));

  const patch: Record<string, unknown> = {};
  if (body.proxied !== undefined) {
    if (!PROXY_TYPES.includes(rec.type)) throw bad(tr("Proxy só vale para A, AAAA e CNAME."));
    patch.proxied = !!body.proxied;
  }
  if (body.content !== undefined) {
    const c = String(body.content).trim();
    if (rec.type === "A" && !V4.test(c)) throw bad(tr("IPv4 inválido."));
    if (rec.type === "AAAA" && !(V6.test(c) && c.includes(":"))) throw bad(tr("IPv6 inválido."));
    if (rec.type === "CNAME" && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+\.?$/i.test(c)) throw bad(tr("Nome de destino inválido."));
    if (rec.type === "TXT" && (c.length === 0 || c.length > 2048)) throw bad(tr("TXT entre 1 e 2048 caracteres."));
    patch.content = c;
  }
  if (body.ttl !== undefined) {
    const t = Number(body.ttl);
    if (!TTLS.includes(t)) throw bad(tr("TTL não permitido."));
    patch.ttl = t;
  }
  if (body.comment !== undefined) patch.comment = String(body.comment).slice(0, 100);
  if (!Object.keys(patch).length) return { ok: true, message: tr("Nada mudou.") };

  const before = { content: rec.content, proxied: !!rec.proxied, ttl: rec.ttl, comment: rec.comment };
  if (patch.content !== undefined && patch.content !== rec.content) requireRecentLogin(env, who, tr("alterar destino DNS"));
  await run(env, who, zoneId, "dns.update", `${rec.type} ${rec.name}`, before, patch, () =>
    cfWrite(env, "PATCH", `/zones/${zoneId}/dns_records/${recordId}`, patch));
  return { ok: true, message: tr("Registro atualizado.") };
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
