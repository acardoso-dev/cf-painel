// Alertas por e-mail, Teams e Slack.
//
//  - E-mail: Cloudflare Email Service (binding send_email "EMAIL").
//  - Teams: webhook do Workflows (Power Automate), com Adaptive Card. Os conectores do Office 365 foram desativados.
//  - Slack: Incoming Webhook (hooks.slack.com).
//
// Eventos: incident (incidente novo), write (alteração feita pelo painel, inclusive de configuração e de alertas),
// token (token da Cloudflare perto de expirar), ingest (coleta parada), test (botão de teste).
// Toda falha de envio é engolida e registrada: alerta nunca pode derrubar a ação que o gerou.

import type { Env } from "./env";
import { tokenInfo } from "./cf";
import { tr, tx, runWithLang } from "./i18n";
import { htmlEscape } from "../shared/util";

export const ALERT_TYPES = ["incident", "sla", "write", "token", "ingest", "drift", "exposure", "ct", "noc", "cfaudit"] as const;
export type AlertType = (typeof ALERT_TYPES)[number] | "test";
export const SEVERITIES = ["Crítica", "Alta", "Média", "Baixa"] as const;
const SEV_RANK: Record<string, number> = { Crítica: 4, Alta: 3, Média: 2, Baixa: 1 };

const MAX_ALERTS_PER_HOUR = 40;
const MAX_TESTS_PER_HOUR = 5;
const SEND_TIMEOUT_MS = 4000;

export interface AlertCfg {
  /** idioma dos alertas e dos textos gerados nas tarefas agendadas */
  lang: "pt" | "en";
  emailTo: string[];
  emailFrom: string;
  teamsUrl: string;
  slackUrl: string;
  /** de onde vem cada URL: segredo do Worker (não editável no painel) ou o painel */
  teamsFromSecret: boolean;
  slackFromSecret: boolean;
  events: string[];
  minSeverity: string;
  panelUrl: string;
}

export interface AlertMsg {
  type: AlertType;
  title: string;
  lines: [string, string][];
  /** não repete a mesma chave dentro da janela */
  dedupe?: string;
  dedupeHours?: number;
  /** Sufixo de link direto pro painel (ver parseDeepLink em web/src/App.tsx), ex. "#gr-cyber.dev?tab=incidents&id=123".
   *  Concatenado ao panelUrl configurado; sem isso, o botão/link leva só pra raiz do painel (comportamento de antes). */
  url?: string;
  /** Texto do botão/link, quando url está presente (padrão: "Abrir o painel"). */
  linkLabel?: string;
}

const bad = (m: string) => Object.assign(new Error(m), { status: 400 });

// ------------------------------------------------------------------ validação

const EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

export function parseEmails(v: unknown): string[] {
  const list = (Array.isArray(v) ? v : String(v ?? "").split(/[,;\s]+/)).map((s) => String(s).trim().toLowerCase()).filter(Boolean);
  const uniq = [...new Set(list)];
  if (uniq.length > 5) throw bad(tr("No máximo 5 destinatários de e-mail."));
  for (const e of uniq) if (!EMAIL_RE.test(e) || e.length > 120) throw bad(tr("E-mail inválido: {0}", [e.slice(0, 60)]));
  return uniq;
}

export function checkSlackUrl(u: string): string {
  if (!/^https:\/\/hooks\.slack\.com\/(services|triggers|workflows)\/[A-Za-z0-9/_-]{8,200}$/.test(u)) {
    throw bad("URL do Slack inválida. Use um Incoming Webhook: https://hooks.slack.com/services/…");
  }
  return u;
}

export function checkTeamsUrl(u: string): string {
  let url: URL;
  try { url = new URL(u); } catch { throw bad(tr("URL do Teams inválida.")); }
  const okHost = /(\.logic\.azure\.com|\.api\.powerplatform\.com|\.webhook\.office\.com)$/.test(url.hostname);
  if (url.protocol !== "https:" || !okHost || (url.port && url.port !== "443") || url.username || url.password || u.length > 1800) {
    throw bad(tr("URL do Teams inválida. Use o webhook do Workflows (…logic.azure.com ou …api.powerplatform.com)."));
  }
  return u;
}

/** Mostra só o host e o fim da URL (o resto é credencial). */
export function maskUrl(u: string): string {
  try { return `${new URL(u).hostname}/…${u.slice(-4)}`; } catch { return "configurado"; }
}

const checkHttps = (u: string) => {
  try { const x = new URL(u); if (x.protocol === "https:" && !x.username && u.length <= 300) return u; } catch { /* cai no erro */ }
  throw bad("Endereço do painel inválido (use https://…).");
};

// ------------------------------------------------------------------ configuração

const KEYS = ["email_to", "email_from", "teams_url", "slack_url", "events", "min_severity", "panel_url", "lang"] as const;
type Key = (typeof KEYS)[number];

async function rows(env: Env): Promise<Map<string, string>> {
  try {
    const r = await env.DB.prepare("SELECT key, value FROM alert_config").all<{ key: string; value: string }>();
    return new Map(r.results.map((x) => [x.key, x.value]));
  } catch {
    return new Map(); // migração 0006 ainda não aplicada
  }
}

export async function loadAlertCfg(env: Env): Promise<AlertCfg> {
  const m = await rows(env);
  const teamsSecret = (env.ALERT_TEAMS_WEBHOOK || "").trim();
  const slackSecret = (env.ALERT_SLACK_WEBHOOK || "").trim();
  return {
    emailTo: (m.get("email_to") || "").split(",").map((s) => s.trim()).filter(Boolean),
    emailFrom: m.get("email_from") || "",
    teamsUrl: teamsSecret || m.get("teams_url") || "",
    slackUrl: slackSecret || m.get("slack_url") || "",
    teamsFromSecret: !!teamsSecret,
    slackFromSecret: !!slackSecret,
    events: m.has("events") ? (m.get("events") || "").split(",").filter(Boolean) : [...ALERT_TYPES],
    minSeverity: m.get("min_severity") || "Alta",
    panelUrl: m.get("panel_url") || "",
    lang: m.get("lang") === "en" ? "en" : "pt",
  };
}

export const hasChannel = (c: AlertCfg) => !!(c.teamsUrl || c.slackUrl || (c.emailTo.length && c.emailFrom));

/** Visão para a tela: nunca devolve as URLs inteiras. */
export async function alertsView(env: Env) {
  const c = await loadAlertCfg(env);
  let log: unknown[] = [];
  try {
    log = (await env.DB.prepare("SELECT at, type, title, channels, result FROM alert_log ORDER BY id DESC LIMIT 20").all()).results;
  } catch { /* tabela ausente */ }
  return {
    email: { to: c.emailTo, from: c.emailFrom, bindingPresent: !!env.EMAIL },
    teams: { configured: !!c.teamsUrl, masked: c.teamsUrl ? maskUrl(c.teamsUrl) : "", fromSecret: c.teamsFromSecret },
    slack: { configured: !!c.slackUrl, masked: c.slackUrl ? maskUrl(c.slackUrl) : "", fromSecret: c.slackFromSecret },
    events: c.events, allEvents: ALERT_TYPES, minSeverity: c.minSeverity, severities: SEVERITIES, panelUrl: c.panelUrl,
    maxPerHour: MAX_ALERTS_PER_HOUR, lang: c.lang,
    log,
  };
}

/** Valida e grava. URL vazia remove o canal. Devolve o que mudou (sem valores secretos). */
export async function saveAlertCfg(env: Env, actor: string, body: any) {
  const old = await loadAlertCfg(env);
  const sets: [Key, string | null][] = [];
  const changed: string[] = [];
  const set = (k: Key, v: string | null, label: string) => { sets.push([k, v]); changed.push(label); };

  if (body.email_to !== undefined) set("email_to", parseEmails(body.email_to).join(","), tr("e-mail (destinatários)"));
  if (body.email_from !== undefined) {
    const f = String(body.email_from).trim().toLowerCase();
    if (f && !EMAIL_RE.test(f)) throw bad(tr("Remetente inválido."));
    set("email_from", f, "e-mail (remetente)");
  }
  if (body.teams_url !== undefined) {
    if (old.teamsFromSecret) throw bad(tr("O Teams está definido por segredo do Worker (ALERT_TEAMS_WEBHOOK). Altere pelo wrangler."));
    const u = String(body.teams_url).trim();
    set("teams_url", u ? checkTeamsUrl(u) : "", u ? "Teams (URL trocada)" : "Teams (removido)");
  }
  if (body.slack_url !== undefined) {
    if (old.slackFromSecret) throw bad(tr("O Slack está definido por segredo do Worker (ALERT_SLACK_WEBHOOK). Altere pelo wrangler."));
    const u = String(body.slack_url).trim();
    set("slack_url", u ? checkSlackUrl(u) : "", u ? "Slack (URL trocada)" : "Slack (removido)");
  }
  if (body.events !== undefined) {
    const ev = (Array.isArray(body.events) ? body.events : []).map(String);
    if (ev.some((e: string) => !(ALERT_TYPES as readonly string[]).includes(e))) throw bad(tr("Tipo de alerta inválido."));
    set("events", [...new Set(ev)].join(","), tr("tipos de alerta"));
  }
  if (body.min_severity !== undefined) {
    if (!(SEVERITIES as readonly string[]).includes(String(body.min_severity))) throw bad(tr("Severidade inválida."));
    set("min_severity", String(body.min_severity), tr("severidade mínima"));
  }
  if (body.lang !== undefined) {
    const l = String(body.lang);
    if (l !== "pt" && l !== "en") throw bad(tr("Idioma inválido."));
    set("lang", l, tr("idioma dos alertas"));
  }
  if (body.panel_url !== undefined) {
    const u = String(body.panel_url).trim();
    set("panel_url", u ? checkHttps(u) : "", tr("endereço do painel"));
  }
  if (!sets.length) return { ok: true, message: tr("Nada mudou."), changed: [] as string[] };

  // Quem remove ou troca um canal avisa os canais antigos antes (impede silenciar o alerta sem ninguém ver).
  await notify(env, {
    type: "write", title: tr("Configuração de alertas alterada"),
    lines: [[tr("O que foi feito"), tr("Alterou a configuração dos alertas: {0}", [changed.join(", ")])], [tr("Quem"), actor], [tr("Quando"), agora()]],
  }, { cfg: old, force: true });

  const now = new Date().toISOString();
  const stmts = sets.map(([k, v]) => v === "" || v === null
    ? env.DB.prepare("DELETE FROM alert_config WHERE key = ?").bind(k)
    : env.DB.prepare(`INSERT INTO alert_config (key, value, updated_at, updated_by) VALUES (?,?,?,?)
                      ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at, updated_by = excluded.updated_by`)
      .bind(k, v, now, actor));
  stmts.push(env.DB.prepare("INSERT INTO audit_log (at, actor, action, target, before, after, result) VALUES (?,?,?,?,?,?,?)")
    .bind(now, actor, "alerts.update", changed.join(", ").slice(0, 400), "null", "null", "ok"));
  await env.DB.batch(stmts);
  return { ok: true, message: tr("Alertas atualizados."), changed };
}

// ------------------------------------------------------------------ envio

const clean = (s: unknown, n = 300) => String(s ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, n);
const esc = htmlEscape;

/** Link completo do alerta: panelUrl + sufixo de deep-link (m.url), quando os dois existem. Sem panelUrl
 *  configurado, não tem link nenhum — como antes. Sem m.url, cai na raiz do painel — como antes. */
const linkOf = (panelUrl: string, m: AlertMsg) => panelUrl ? panelUrl.replace(/\/+$/, "") + (m.url ?? "") : "";
const linkLabel = (m: AlertMsg) => m.linkLabel || tr("Abrir o painel");

/** Monta o sufixo de deep-link (ver parseDeepLink em web/src/App.tsx): "#<zona>?tab=...&..." — zoneName
 *  vazio devolve undefined (sem zona resolvida, não dá pra montar link nenhum pra ela). */
export function zoneLink(zoneName: string, tab: string, extra: Record<string, string> = {}): string | undefined {
  if (!zoneName) return undefined;
  return `#${encodeURIComponent(zoneName)}?${new URLSearchParams({ tab, ...extra }).toString()}`;
}

/** Deep-link pra fora de uma zona específica — hoje só a tela de Configurações (token, auditoria da conta). */
export const settingsLink = (): string => "#?page=settings";

/** Busca o nome (domínio) da zona a partir do id, pra montar o link — "" se não achar. */
export async function zoneNameOf(env: Env, zoneId: string | null | undefined): Promise<string> {
  if (!zoneId) return "";
  return (await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>())?.name ?? "";
}

async function postJson(url: string, body: unknown) {
  const r = await fetch(url, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
    signal: AbortSignal.timeout(SEND_TIMEOUT_MS), redirect: "manual",
  });
  // Teams/Workflows responde 200 ou 202; Slack responde 200 "ok".
  if (!(r.status >= 200 && r.status < 300)) throw new Error(`HTTP ${r.status}`);
}

function teamsCard(m: AlertMsg, panelUrl: string) {
  const link = linkOf(panelUrl, m);
  return {
    type: "message",
    attachments: [{
      contentType: "application/vnd.microsoft.card.adaptive", contentUrl: null,
      content: {
        $schema: "http://adaptivecards.io/schemas/adaptive-card.json", type: "AdaptiveCard", version: "1.4",
        body: [
          { type: "TextBlock", text: clean(m.title, 200), weight: "Bolder", size: "Medium", wrap: true },
          { type: "FactSet", facts: m.lines.slice(0, 20).map(([title, value]) => ({ title: clean(title, 60), value: clean(value, 700) })) },
        ],
        ...(link ? { actions: [{ type: "Action.OpenUrl", title: linkLabel(m), url: link }] } : {}),
      },
    }],
  };
}

const chunk = <T,>(a: T[], n: number): T[][] => { const o: T[][] = []; for (let i = 0; i < a.length; i += n) o.push(a.slice(i, i + n)); return o; };

function slackBody(m: AlertMsg, panelUrl: string) {
  const sx = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const link = linkOf(panelUrl, m);
  return {
    text: clean(m.title, 200),
    blocks: [
      { type: "header", text: { type: "plain_text", text: clean(m.title, 150) } },
      ...chunk(m.lines.slice(0, 20), 10).map((part) => ({ type: "section", fields: part.map(([k, v]) => ({ type: "mrkdwn", text: `*${sx(clean(k, 60))}*\n${sx(clean(v, 700))}` })) })),
      ...(link ? [{ type: "actions", elements: [{ type: "button", text: { type: "plain_text", text: linkLabel(m) }, url: link }] }] : []),
    ],
  };
}

async function sendEmail(env: Env, cfg: AlertCfg, m: AlertMsg) {
  const mail = env.EMAIL;
  if (!mail) throw new Error(tr("binding EMAIL não configurado no wrangler.toml"));
  const link = linkOf(cfg.panelUrl, m);
  const text = `${clean(m.title, 200)}\n\n${m.lines.map(([k, v]) => `${clean(k, 60)}: ${clean(v, 700)}`).join("\n")}${link ? `\n\n${link}` : ""}\n`;
  const html = `<div style="font-family:Arial,sans-serif;font-size:14px"><h3 style="margin:0 0 12px">${esc(clean(m.title, 200))}</h3>`
    + `<table cellpadding="4">${m.lines.map(([k, v]) => `<tr><td style="color:#666">${esc(clean(k, 60))}</td><td>${esc(clean(v, 700))}</td></tr>`).join("")}</table>`
    + `${link ? `<p><a href="${esc(link)}">${esc(linkLabel(m))}</a></p>` : ""}</div>`;
  const results = await Promise.allSettled(cfg.emailTo.map((to) =>
    mail.send({ to, from: { email: cfg.emailFrom, name: tr("Painel WAF") }, subject: tr("[Painel WAF] {0}", [clean(m.title, 150)]), text, html })));
  const failed = results.filter((r) => r.status === "rejected") as PromiseRejectedResult[];
  if (failed.length === results.length) throw new Error(clean(failed[0].reason?.message || failed[0].reason, 160));
  if (failed.length) throw new Error(tr("{0} de {1} destinatários falharam", [failed.length, results.length]));
}

export type ChannelName = "email" | "teams" | "slack";

async function deliver(env: Env, cfg: AlertCfg, m: AlertMsg, only?: ChannelName[]) {
  const out: Record<string, string> = {};
  const jobs: Promise<void>[] = [];
  const run = (name: ChannelName, fn: () => Promise<void>) => {
    if (only && !only.includes(name)) return;
    jobs.push(fn().then(() => { out[name] = "ok"; }, (e) => { out[name] = tr("erro: {0}", [clean((e as Error).message, 120)]); }));
  };
  if (cfg.teamsUrl) run("teams", () => postJson(cfg.teamsUrl, teamsCard(m, cfg.panelUrl)));
  if (cfg.slackUrl) run("slack", () => postJson(cfg.slackUrl, slackBody(m, cfg.panelUrl)));
  if (cfg.emailTo.length && cfg.emailFrom) run("email", () => sendEmail(env, cfg, m));
  await Promise.all(jobs);
  return out;
}

async function logAlert(env: Env, m: Pick<AlertMsg, "type" | "title" | "dedupe">, result: string, channels: string) {
  try {
    await env.DB.prepare("INSERT INTO alert_log (at, type, dedupe_key, title, channels, result) VALUES (?,?,?,?,?,?)")
      .bind(new Date().toISOString(), m.type, m.dedupe ?? null, clean(m.title, 200), channels, result.slice(0, 400)).run();
  } catch { /* tabela ausente: segue sem registro */ }
}

/** Envia o alerta aos canais configurados. Nunca lança erro. */
export async function notify(env: Env, m: AlertMsg, opts: { cfg?: AlertCfg; force?: boolean; only?: ChannelName[] } = {}): Promise<Record<string, string>> {
  try {
    const cfg = opts.cfg ?? await loadAlertCfg(env);
    if (!hasChannel(cfg)) return {};
    if (!opts.force && m.type !== "test" && !cfg.events.includes(m.type)) return {};
    const nowMs = Date.now();
    if (m.dedupe && !opts.force) {
      const since = new Date(nowMs - (m.dedupeHours ?? 24) * 3600_000).toISOString();
      const hit = await env.DB.prepare("SELECT 1 AS x FROM alert_log WHERE dedupe_key = ? AND at >= ? LIMIT 1").bind(m.dedupe, since).first();
      if (hit) return {};
    }
    if (!opts.force) {
      const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM alert_log WHERE at >= ? AND type <> 'test'")
        .bind(new Date(nowMs - 3600_000).toISOString()).first<{ n: number }>();
      if ((c?.n ?? 0) >= MAX_ALERTS_PER_HOUR) return { limite: tr("mais de {0} alertas na última hora", [MAX_ALERTS_PER_HOUR]) };
    }
    const msg = cfg.lang === "en" ? runWithLang("en", () => ({ ...m, title: tx(m.title), lines: m.lines.map(([k, v]) => [tx(k), tx(v)] as [string, string]) })) : m;
    const res = await runWithLang(cfg.lang, () => deliver(env, cfg, msg, opts.only));
    await logAlert(env, m, Object.values(res).every((v) => v === "ok") ? "ok" : "falha parcial", Object.entries(res).map(([k, v]) => `${k}:${v}`).join(" | "));
    return res;
  } catch (e) {
    console.error("alerta:", (e as Error).message);
    return { erro: tr("falha ao enviar") };
  }
}

/** Teste manual: no máximo 5 por hora. */
export async function testAlert(env: Env, actor: string, channel: string) {
  const only: ChannelName[] | undefined = channel === "all" ? undefined : [channel as ChannelName];
  if (only && !["email", "teams", "slack"].includes(channel)) throw bad(tr("Canal inválido."));
  const c = await env.DB.prepare("SELECT COUNT(*) AS n FROM alert_log WHERE at >= ? AND type = 'test'")
    .bind(new Date(Date.now() - 3600_000).toISOString()).first<{ n: number }>().catch(() => null);
  if ((c?.n ?? 0) >= MAX_TESTS_PER_HOUR) throw Object.assign(new Error(tr("Limite de {0} testes por hora.", [MAX_TESTS_PER_HOUR])), { status: 429 });
  const cfg = await loadAlertCfg(env);
  if (!hasChannel(cfg)) throw bad(tr("Nenhum canal configurado."));
  const results = await deliver(env, cfg, { type: "test", title: tr("Teste de alerta do Painel WAF"), lines: [[tr("Enviado por"), actor], [tr("Quando"), new Date().toISOString()]] }, only);
  await logAlert(env, { type: "test", title: tr("Teste de alerta") }, Object.values(results).every((v) => v === "ok") ? "ok" : "falha", Object.entries(results).map(([k, v]) => `${k}:${v}`).join(" | "));
  if (!Object.keys(results).length) throw bad(tr("Esse canal não está configurado."));
  return { ok: Object.values(results).every((v) => v === "ok"), results };
}

// ------------------------------------------------------------------ gatilhos

const ACTION_PT: Record<string, string> = {
  "ip_rule.create": tr("Regra de IP criada"), "ip_rule.delete": tr("Regra de IP removida"), "ip_rule.expire": tr("Regra de IP expirada"),
  "waf_rule.create": tr("Regra do WAF criada"), "waf_rule.update": tr("Regra do WAF alterada"), "waf_rule.delete": tr("Regra do WAF removida"),
  "setting.update": tr("Configuração da zona alterada"), "dns.update": "Registro DNS alterado",
  "config.update": tr("Configuração do painel alterada"), "config.reset": tr("Configuração do painel restaurada"),
  "alerts.update": tr("Configuração de alertas alterada"),
};

export const MODE_PT: Record<string, string> = {
  block: tr("Bloqueio"), challenge: tr("Desafio"), js_challenge: tr("Desafio JS"), managed_challenge: tr("Desafio gerenciado"), whitelist: tr("Liberação (allowlist)"),
};
const TARGET_PT: Record<string, string> = { ip: "IP", ip_range: "Faixa de IPs", ip6: "IPv6", asn: "ASN", country: tr("País") };

const val = (v: unknown, n = 400): string => {
  if (v === null || v === undefined || v === "") return "(vazio)";
  if (typeof v === "boolean") return v ? tr("ligado") : tr("desligado");
  const t = typeof v === "string" ? v : JSON.stringify(v);
  return t.length > n ? `${t.slice(0, n)}…` : t;
};
const agora = () => tr("{0} (horário de Brasília)", [new Date().toLocaleString("pt-BR", { timeZone: "America/Sao_Paulo" })]);
const dif = (before: any, after: any): [string, string][] => {
  const out: [string, string][] = [];
  for (const k of Object.keys(after ?? {})) {
    const b = before?.[k], a = after[k];
    if (JSON.stringify(b) !== JSON.stringify(a)) out.push([tr("Campo {0}", [k]), `${val(b, 200)} → ${val(a, 200)}`]);
  }
  return out;
};

export interface AuditDetail { before?: unknown; after?: unknown; incidentId?: number | null }

/** Monta o resumo e os detalhes do que foi feito, conforme a ação. */
function auditLines(action: string, target: string, d: AuditDetail): { resumo: string; lines: [string, string][] } {
  const b: any = d.before ?? null, a: any = d.after ?? null;
  const L: [string, string][] = [];
  switch (action) {
    case "ip_rule.create": {
      const t = TARGET_PT[a?.target] || a?.target;
      L.push([tr("Regra"), `${MODE_PT[a?.mode] || a?.mode} em ${t} ${a?.value}`], [tr("Validade"), a?.expires_hours ? tr("{0} h (a regra é removida sozinha depois)", [a.expires_hours]) : tr("sem validade")]);
      const note = String(a?.notes ?? "").replace(/^\[painel [^\]]+\]\s*/, "");
      if (note) L.push(["Motivo informado", note]);
      return { resumo: tr("Criou uma regra de {0} para {1} {2}", [(MODE_PT[a?.mode] || a?.mode || "").toLowerCase(), t, a?.value]), lines: L };
    }
    case "ip_rule.delete":
      L.push([tr("Regra removida"), `${MODE_PT[b?.mode] || b?.mode} em ${TARGET_PT[b?.target] || b?.target} ${b?.value}`]);
      if (b?.notes) L.push(["Motivo original", String(b.notes).replace(/^\[painel [^\]]+\]\s*/, "")]);
      return { resumo: tr("Removeu a regra de {0} de {1}", [(MODE_PT[b?.mode] || b?.mode || "").toLowerCase(), b?.value]), lines: L };
    case "waf_rule.create":
      L.push([tr("Nome"), val(a?.description, 200)], [tr("Ação"), val(a?.action)], [tr("Expressão"), val(a?.expression, 500)], ["Ligada", val(a?.enabled)], [tr("Posição"), val(a?.position)]);
      return { resumo: tr("Criou a regra do WAF \"{0}\" ({1})", [val(a?.description, 80), val(a?.action)]), lines: L };
    case "waf_rule.update":
      L.push([tr("Regra"), target], ...dif(b, a));
      return { resumo: tr("Alterou a regra do WAF \"{0}\"", [target]), lines: L };
    case "waf_rule.delete":
      L.push([tr("Regra removida"), val(b?.description, 200)], [tr("Ação que tinha"), val(b?.action)], [tr("Expressão que tinha"), val(b?.expression, 500)], ["Estava ligada", val(b?.enabled)]);
      return { resumo: tr("Removeu a regra do WAF \"{0}\"", [val(b?.description, 80)]), lines: L };
    case "setting.update":
      L.push([tr("Configuração"), target], [tr("Valor anterior"), val(b)], [tr("Novo valor"), val(a)]);
      return { resumo: tr("Mudou a configuração {0} da zona", [target]), lines: L };
    case "dns.update":
      L.push(["Registro", target], ...dif(b, a));
      return { resumo: tr("Alterou o registro DNS {0}", [target]), lines: L };
    case "config.update":
    case "config.reset":
      L.push(["Chave", target], [tr("Valor anterior"), val(b, 300)], [action === "config.reset" ? tr("Voltou ao padrão") : tr("Novo valor"), action === "config.reset" ? "sim" : val(a, 300)]);
      return { resumo: action === "config.reset" ? tr("Restaurou o padrão da configuração {0}", [target]) : tr("Alterou a configuração do painel {0}", [target]), lines: L };
    default:
      L.push(["Alvo", target]);
      return { resumo: ACTION_PT[action] || action, lines: L };
  }
}

/** Alteração feita pelo painel (já gravada na auditoria). */
export async function notifyAudit(env: Env, actor: string, zoneId: string | null, action: string, target: string, result: string, detail: AuditDetail = {}) {
  if (actor.startsWith("sistema") || action === "ip_rule.expire") return;
  const lang = (await loadAlertCfg(env).catch(() => null))?.lang ?? "pt";
  return runWithLang(lang, () => notifyAuditIn(env, actor, zoneId, action, target, result, detail));
}
async function notifyAuditIn(env: Env, actor: string, zoneId: string | null, action: string, target: string, result: string, detail: AuditDetail) {
  try {
    let zone = "";
    if (zoneId) zone = (await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>())?.name ?? "";
    const failed = result.startsWith("erro");
    const { resumo, lines } = auditLines(action, target, detail);
    // Deep-link pelo prefixo da ação: regra do WAF -> aba Regras, acesso (IP rule) -> Ações, DNS -> DNS,
    // configuração da zona -> Configurações da zona; sem zona (config.* é da conta, não de uma zona) ->
    // Configurações da conta. Ligado a um incidente (ex. verdict/comentário) -> abre o incidente direto.
    const tabFor = (a: string): string =>
      a.startsWith("waf_rule") ? "rules" : a.startsWith("ip_rule") ? "actions" : a.startsWith("dns") ? "dns" : "settings";
    const url = detail.incidentId && zone ? zoneLink(zone, "incidents", { id: String(detail.incidentId) })
      : zone ? zoneLink(zone, tabFor(action)) : settingsLink();
    await notify(env, {
      type: "write",
      title: `${failed ? "Tentativa falhou: " : ""}${ACTION_PT[action] || action}${zone ? ` em ${zone}` : ""}`,
      lines: [
        [tr("O que foi feito"), `${failed ? "Tentou: " : ""}${resumo}`],
        [tr("Quem"), actor], ...(zone ? [[tr("Zona"), zone] as [string, string]] : []),
        ...lines,
        [tr("Resultado"), failed ? result : tr("Aplicado na Cloudflare com sucesso")],
        ...(detail.incidentId ? [[tr("Incidente ligado"), `#${detail.incidentId}`] as [string, string]] : []),
        [tr("Quando"), agora()],
      ],
      url, linkLabel: detail.incidentId ? tr("Abrir o incidente") : zone ? tr("Ver na zona") : tr("Ver configurações"),
    });
  } catch (e) { console.error("alerta de auditoria:", (e as Error).message); }
}

/** Verificações periódicas (hora cheia): incidentes novos, tokens e coleta parada. */
export async function runAlertChecks(env: Env): Promise<string> {
  const cfg = await loadAlertCfg(env);
  if (!hasChannel(cfg)) return tr("sem canal");
  let sent = 0;
  const done = async (m: AlertMsg) => { const r = await notify(env, m, { cfg }); if (Object.keys(r).length) sent++; };

  if (cfg.events.includes("incident")) {
    const min = SEV_RANK[cfg.minSeverity] ?? 3;
    const list = (await env.DB.prepare(
      `SELECT i.id, i.title, i.severity, i.events, i.first_seen, i.ip_count, i.mitigated, i.not_mitigated, i.exposed,
              i.asn, i.asn_desc, i.country, i.tool, i.kind, z.name AS zone
       FROM incidents i JOIN zones z ON z.id = i.zone_id
        WHERE i.status = 'new' AND i.first_seen >= ? ORDER BY i.first_seen DESC LIMIT 20`)
      .bind(new Date(Date.now() - 24 * 3600_000).toISOString()).all<any>()).results;
    let n = 0;
    for (const i of list) {
      if ((SEV_RANK[i.severity] ?? 0) < min || n >= 5) continue;
      const before = sent;
      await done({
        type: "incident", dedupe: `incident:${i.id}`, dedupeHours: 24 * 30,
        title: tr("Incidente {0}: {1}", [i.severity, clean(i.title, 120)]),
        lines: [
          [tr("Zona"), i.zone], [tr("Severidade"), i.severity], [tr("Tipo"), i.kind === "campaign" ? tr("Campanha (vários IPs)") : "IP"],
          [tr("Eventos"), String(i.events)], [tr("IPs envolvidos"), String(i.ip_count ?? 1)],
          [tr("Mitigados / não mitigados"), `${i.mitigated ?? 0} / ${i.not_mitigated ?? 0}`],
          ...(i.exposed ? [[tr("Expostos (não bloqueados)"), String(i.exposed)] as [string, string]] : []),
          ...(i.asn ? [[tr("ASN"), `${i.asn}${i.asn_desc ? ` (${i.asn_desc})` : ""}`] as [string, string]] : []),
          ...(i.country ? [[tr("País"), i.country] as [string, string]] : []),
          ...(i.tool ? [[tr("Ferramenta detectada"), i.tool] as [string, string]] : []),
          [tr("Início"), i.first_seen],
        ],
        url: zoneLink(i.zone, "incidents", { id: String(i.id) }), linkLabel: tr("Abrir o incidente"),
      });
      if (sent > before) n++;
    }
  }

  // SLA de reconhecimento: incidente Crítico/Alto que continua "novo" além do prazo (SLA_ACK_MINUTES, padrão 30 min).
  if (cfg.events.includes("sla")) {
    const slaMin = Number(env.SLA_ACK_MINUTES) || 30;
    const late = (await env.DB.prepare(
      `SELECT i.id, i.title, i.severity, i.created_at, i.events, i.ip_count, i.assigned_to, z.name AS zone
       FROM incidents i JOIN zones z ON z.id = i.zone_id
        WHERE i.status = 'new' AND i.severity IN ('Crítica','Alta') AND i.created_at <= ? AND i.created_at >= ? ORDER BY i.created_at LIMIT 10`)
      .bind(new Date(Date.now() - slaMin * 60_000).toISOString(), new Date(Date.now() - 7 * 86400_000).toISOString()).all<any>()).results;
    for (const i of late) {
      const min = Math.round((Date.now() - Date.parse(i.created_at)) / 60_000);
      await done({
        type: "sla", dedupe: `sla:${i.id}`, dedupeHours: 24 * 7,
        title: tr("SLA estourado: incidente #{0} sem reconhecer", [i.id]),
        lines: [
          [tr("Zona"), i.zone], [tr("Incidente"), clean(i.title, 120)], [tr("Severidade"), i.severity],
          [tr("Eventos"), String(i.events)], [tr("IPs envolvidos"), String(i.ip_count ?? 1)],
          [tr("Responsável"), i.assigned_to || tr("ninguém designado")],
          [tr("Sem reconhecer há"), tr("{0} min (SLA {1} min)", [min, slaMin])],
        ],
        url: zoneLink(i.zone, "incidents", { id: String(i.id) }), linkLabel: tr("Abrir o incidente"),
      });
    }
  }

  if (cfg.events.includes("token")) {
    for (const which of ["read", "write"] as const) {
      const t = await tokenInfo(env, which).catch(() => null);
      if (!t || t.kind === "unknown") continue;
      const days = t.expires_on ? Math.ceil((Date.parse(t.expires_on) - Date.now()) / 86400_000) : null;
      if (t.status !== "active" || (days !== null && days <= 14)) {
        await done({
          type: "token", dedupe: `token:${which}:${t.expires_on || t.status}`, dedupeHours: 24,
          title: t.status !== "active" ? tr("Token da Cloudflare inativo") : tr("Token da Cloudflare expira em {0} dia(s)", [days]),
          lines: [
            ["Token", which === "write" ? "CF_API_TOKEN_WRITE" : "CF_API_TOKEN"], [tr("Status"), t.status || "?"],
            ["Expira em", t.expires_on || tr("sem data")],
            ...(days !== null ? [[tr("Dias restantes"), String(days)] as [string, string]] : []),
            [tr("Ação"), tr("Gere um novo token na Cloudflare e atualize o secret no Worker")],
          ],
          url: settingsLink(), linkLabel: tr("Ver configurações"),
        });
      }
    }
  }

  if (cfg.events.includes("ingest")) {
    const stale = (await env.DB.prepare(
      `SELECT z.id, z.name, s.last_run, s.last_error FROM sync_state s JOIN zones z ON z.id = s.zone_id
        WHERE s.kind = 'events' AND s.last_run IS NOT NULL AND (s.last_run < ? OR s.last_error IS NOT NULL) LIMIT 10`)
      .bind(new Date(Date.now() - 90 * 60_000).toISOString()).all<any>()).results;
    for (const z of stale) {
      const minAgo = z.last_run ? Math.round((Date.now() - Date.parse(z.last_run)) / 60_000) : null;
      await done({
        type: "ingest", dedupe: `ingest:${z.id}`, dedupeHours: 6,
        title: tr("Coleta de eventos com problema: {0}", [z.name]),
        lines: [
          [tr("Zona"), z.name], [tr("Última execução"), z.last_run],
          ...(minAgo !== null ? [[tr("Há quanto tempo"), tr("{0} min atrás", [minAgo])] as [string, string]] : []),
          [tr("Erro"), z.last_error || tr("sem atualização há mais de 90 min")],
        ],
        url: zoneLink(z.name, "overview"), linkLabel: tr("Ver visão geral"),
      });
    }
  }

  try { await env.DB.prepare("DELETE FROM config_changes WHERE at < ?").bind(new Date(Date.now() - 180 * 86400_000).toISOString()).run(); } catch { /* ok */ }
  try { await env.DB.prepare("DELETE FROM alert_log WHERE at < ?").bind(new Date(Date.now() - 30 * 86400_000).toISOString()).run(); } catch { /* ok */ }
  return tr("{0} enviado(s)", [sent]);
}
