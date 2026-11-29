// Postura de segurança da zona: checklist com nota, calculado só com o que já está no D1 (nenhuma chamada à Cloudflare).

import type { Env } from "./env";
import { tr } from "./i18n";

export type Status = "ok" | "warn" | "fail" | "info";
export interface Check {
  id: string;
  group: "tls" | "waf" | "dns" | "email" | "acesso";
  title: string;
  status: Status;
  weight: number;
  detail: string;
  /** o que fazer; "tab" aponta a aba do painel onde se corrige */
  fix?: string;
  tab?: "settings" | "rules" | "dns";
}

export interface Posture { score: number; grade: string; earned: number; max: number; counts: Record<Status, number>; checks: Check[] }

export const gradeOf = (s: number) => (s >= 90 ? "A" : s >= 80 ? "B" : s >= 65 ? "C" : s >= 50 ? "D" : "E");

/** Nomes que costumam ficar sem proxy de propósito (e-mail, VPN, FTP). */
export const EXPECTED_UNPROXIED = /^(mail|smtp|imap|pop3?|mx\d*|webmail|autodiscover|autoconfig|ftp|sftp|vpn|ns\d*|_domainconnect)\b/i;

type Row = Record<string, any>;
const val = (m: Map<string, unknown>, k: string) => m.get(k);

export async function computePosture(env: Env, zoneId: string): Promise<Posture> {
  const db = env.DB;
  const [zone, settingsR, dnsR, rulesR] = await db.batch([
    db.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId),
    db.prepare("SELECT setting_id, value FROM zone_settings WHERE zone_id = ?").bind(zoneId),
    db.prepare("SELECT type, name, content, proxied FROM dns_records WHERE zone_id = ?").bind(zoneId),
    db.prepare("SELECT phase, action, enabled FROM rules WHERE zone_id = ?").bind(zoneId),
  ]);
  const zoneName = String((zone.results[0] as Row | undefined)?.name ?? "").toLowerCase();
  const S = new Map<string, unknown>();
  for (const r of settingsR.results as Row[]) {
    try { S.set(r.setting_id, JSON.parse(r.value)); } catch { S.set(r.setting_id, r.value); }
  }
  const dns = dnsR.results as Row[];
  const rules = rulesR.results as Row[];
  const haveSettings = S.size > 0;

  const checks: Check[] = [];
  const add = (c: Check) => checks.push(c);

  // ---------------- TLS e acesso
  if (haveSettings) {
    const ssl = String(val(S, "ssl") ?? "");
    add({ id: "ssl", group: "tls", title: tr("Modo SSL/TLS"), weight: 10, tab: "settings",
      status: ssl === "strict" ? "ok" : ssl === "full" ? "warn" : "fail",
      detail: tr("Modo atual: {0}.", [ssl || tr("desconhecido")]),
      fix: ssl === "strict" ? undefined : tr("Use Full (strict): a Cloudflare passa a validar o certificado da origem. Full não valida; Flexible e Off deixam o trecho até a origem sem criptografia.") });

    const https = String(val(S, "always_use_https") ?? "");
    add({ id: "https", group: "tls", title: tr("Sempre usar HTTPS"), weight: 6, tab: "settings", status: https === "on" ? "ok" : "fail",
      detail: tr("Atual: {0}.", [https || tr("desconhecido")]), fix: https === "on" ? undefined : tr("Ligue para redirecionar todo HTTP para HTTPS.") });

    const min = String(val(S, "min_tls_version") ?? "");
    add({ id: "min_tls", group: "tls", title: tr("Versão mínima de TLS"), weight: 6, tab: "settings",
      status: min === "1.2" || min === "1.3" ? "ok" : "fail", detail: tr("Mínimo atual: TLS {0}.", [min || "?"]),
      fix: min === "1.2" || min === "1.3" ? undefined : tr("Suba para TLS 1.2 (1.0 e 1.1 são obsoletos).") });

    const t13 = String(val(S, "tls_1_3") ?? "");
    add({ id: "tls13", group: "tls", title: tr("TLS 1.3"), weight: 3, tab: "settings", status: t13 === "on" || t13 === "zrt" ? "ok" : "warn",
      detail: tr("Atual: {0}.", [t13 || tr("desconhecido")]), fix: t13 === "on" || t13 === "zrt" ? undefined : tr("Ligue o TLS 1.3.") });

    const hsts = (val(S, "security_header") as any)?.strict_transport_security;
    const hstsOk = !!hsts?.enabled && Number(hsts.max_age) >= 15552000;
    add({ id: "hsts", group: "tls", title: tr("HSTS"), weight: 6, tab: "settings",
      status: hstsOk ? "ok" : hsts?.enabled ? "warn" : "warn",
      detail: hsts?.enabled ? tr("Ligado, max-age {0}s.", [hsts.max_age]) : tr("Desligado."),
      fix: hstsOk ? undefined : tr("Ligue com max-age de 6 meses ou mais, depois de confirmar que todos os subdomínios têm HTTPS.") });

    const sec = String(val(S, "security_level") ?? "");
    add({ id: "sec_level", group: "waf", title: tr("Nível de segurança"), weight: 4, tab: "settings",
      status: sec === "essentially_off" ? "fail" : sec === "low" ? "warn" : "ok", detail: tr("Atual: {0}.", [sec || tr("desconhecido")]),
      fix: sec === "essentially_off" || sec === "low" ? "Use Medium ou mais." : undefined });

    const bic = String(val(S, "browser_check") ?? "");
    add({ id: "browser_check", group: "waf", title: tr("Verificação de integridade do navegador"), weight: 2, tab: "settings",
      status: bic === "on" ? "ok" : "warn", detail: tr("Atual: {0}.", [bic || tr("desconhecido")]), fix: bic === "on" ? undefined : tr("Ligue.") });

    const rewrites = String(val(S, "automatic_https_rewrites") ?? "");
    add({ id: "https_rewrites", group: "tls", title: tr("Reescrita automática para HTTPS"), weight: 2, tab: "settings",
      status: rewrites === "on" ? "ok" : "warn", detail: tr("Atual: {0}.", [rewrites || tr("desconhecido")]), fix: rewrites === "on" ? undefined : tr("Ligue para evitar conteúdo misto.") });

    const aop = String(val(S, "tls_client_auth") ?? "");
    add({ id: "aop", group: "acesso", title: tr("Authenticated Origin Pulls"), weight: 5, tab: "settings",
      status: aop === "on" ? "ok" : "warn",
      detail: aop === "on" ? tr("Ligado: a origem só aceita conexões da Cloudflare.") : tr("Atual: {0}. A origem aceita conexões que não passam pela Cloudflare.", [aop || "desconhecido"]),
      fix: aop === "on" ? undefined : tr("Ligue e configure a origem para exigir o certificado de cliente da Cloudflare (ou restrinja o firewall da origem aos IPs da Cloudflare).") });
  } else {
    add({ id: "no_settings", group: "tls", title: tr("Configurações da zona"), weight: 0, status: "info",
      detail: tr("Ainda sem dados. Rode uma sincronização e confira se o token lê as configurações da zona.") });
  }

  // ---------------- WAF
  const custom = rules.filter((r) => r.phase === "http_request_firewall_custom" && r.enabled);
  add({ id: "custom_rules", group: "waf", title: tr("Regras personalizadas do WAF"), weight: 3, tab: "rules",
    status: custom.length ? "ok" : "warn", detail: custom.length ? tr("{0} ativa(s).", [custom.length]) : tr("Nenhuma regra personalizada ativa."),
    fix: custom.length ? undefined : tr("Crie ao menos regras de desafio para caminhos administrativos e login.") });

  const managed = rules.filter((r) => r.phase === "http_request_firewall_managed" && r.action === "execute" && r.enabled);
  add({ id: "managed", group: "waf", title: tr("Ruleset gerenciado ativo"), weight: 6, tab: "rules",
    status: managed.length ? "ok" : "warn", detail: managed.length ? tr("{0} execução(ões) ativa(s).", [managed.length]) : tr("Nenhum ruleset gerenciado em execução."),
    fix: managed.length ? undefined : tr("Ative o Cloudflare Managed Ruleset (disponível também no plano Free) em Segurança → WAF.") });

  const rate = rules.filter((r) => r.phase === "http_ratelimit" && r.enabled);
  add({ id: "ratelimit", group: "waf", title: tr("Limitação de taxa (rate limiting)"), weight: 4, tab: "rules",
    status: rate.length ? "ok" : "warn", detail: rate.length ? tr("{0} regra(s).", [rate.length]) : tr("Nenhuma regra de rate limiting."),
    fix: rate.length ? undefined : tr("Crie uma regra por IP para /login e APIs.") });

  const logOnly = rules.filter((r) => r.action === "log" && r.enabled);
  if (logOnly.length) add({ id: "log_mode", group: "waf", title: tr("Regras só em modo log"), weight: 2, tab: "rules", status: "warn",
    detail: tr("{0} regra(s) só registram.", [logOnly.length]), fix: tr("Veja em Ações e regras quais casam com tráfego suspeito e promova para desafio ou bloqueio.") });

  const skips = rules.filter((r) => r.action === "skip" && r.enabled);
  if (skips.length) add({ id: "skip_rules", group: "waf", title: tr("Exceções (skip) ativas"), weight: 2, tab: "rules",
    status: skips.length > 3 ? "warn" : "info", detail: tr("{0} regra(s) de skip.", [skips.length]),
    fix: skips.length > 3 ? tr("Revise se cada exceção ainda é necessária; elas deixam passar tráfego sem inspeção.") : undefined });

  // ---------------- DNS e e-mail
  const unproxied = dns.filter((r) => ["A", "AAAA", "CNAME"].includes(r.type) && !r.proxied && !EXPECTED_UNPROXIED.test(String(r.name).replace(new RegExp(`\\.${zoneName.replace(/\./g, "\\.")}$`), "")));
  add({ id: "unproxied", group: "dns", title: tr("Registros web sem proxy"), weight: 6, tab: "dns",
    status: unproxied.length ? "warn" : "ok",
    detail: unproxied.length ? tr("{0} registro(s): {1}.", [unproxied.length, unproxied.slice(0, 4).map((r) => r.name).join(", ") + (unproxied.length > 4 ? "…" : "")]) : tr("Todos os registros web passam pela Cloudflare."),
    fix: unproxied.length ? tr("Registros sem proxy mostram o IP real da origem e ignoram o WAF. Ligue o proxy ou confirme que é intencional.") : undefined });

  const caa = dns.some((r) => r.type === "CAA");
  add({ id: "caa", group: "dns", title: tr("Registro CAA"), weight: 2, tab: "dns", status: caa ? "ok" : "info",
    detail: caa ? "Existe CAA." : tr("Sem CAA: qualquer autoridade pode emitir certificados para o domínio."),
    fix: caa ? undefined : "Crie um CAA limitando quem emite certificados." });

  const txt = dns.filter((r) => r.type === "TXT");
  const spf = txt.find((r) => /^"?v=spf1\b/i.test(String(r.content)) && r.name === zoneName);
  const spfAll = spf ? (String(spf.content).match(/([+~?-])all\b/i)?.[1] ?? "") : "";
  add({ id: "spf", group: "email", title: tr("SPF"), weight: 4, tab: "dns",
    status: !spf ? "fail" : spfAll === "-" || spfAll === "~" ? "ok" : "fail",
    detail: !spf ? tr("Sem registro SPF no domínio raiz.") : tr("Termina em \"{0}all\".", [spfAll]),
    fix: !spf ? tr("Crie um TXT v=spf1 com os remetentes autorizados e -all (ou v=spf1 -all se o domínio não envia e-mail).")
      : spfAll === "-" || spfAll === "~" ? undefined : tr("Troque o final por -all (ou ~all): +all e ?all deixam qualquer um falsificar o domínio.") });

  const dmarc = txt.find((r) => r.name === `_dmarc.${zoneName}` && /^"?v=DMARC1/i.test(String(r.content)));
  const policy = dmarc ? (String(dmarc.content).match(/\bp=(\w+)/i)?.[1] ?? "").toLowerCase() : "";
  add({ id: "dmarc", group: "email", title: tr("DMARC"), weight: 4, tab: "dns",
    status: !dmarc ? "fail" : policy === "reject" || policy === "quarantine" ? "ok" : "warn",
    detail: !dmarc ? tr("Sem registro DMARC.") : tr("Política p={0}.", [policy || "?"]),
    fix: !dmarc ? tr("Crie _dmarc com v=DMARC1; p=none; rua=mailto:… para começar a receber relatórios.")
      : policy === "reject" || policy === "quarantine" ? undefined : tr("Suba para quarantine e depois reject, depois de ler os relatórios.") });

  // ---------------- nota
  let earned = 0, max = 0;
  const counts: Record<Status, number> = { ok: 0, warn: 0, fail: 0, info: 0 };
  for (const c of checks) {
    counts[c.status]++;
    if (c.status === "info" || c.weight === 0) continue;
    max += c.weight;
    earned += c.status === "ok" ? c.weight : c.status === "warn" ? c.weight * 0.5 : 0;
  }
  const score = max ? Math.round((earned / max) * 100) : 0;
  const order: Record<Status, number> = { fail: 0, warn: 1, info: 2, ok: 3 };
  checks.sort((a, b) => order[a.status] - order[b.status] || b.weight - a.weight);
  return { score, grade: gradeOf(score), earned: Math.round(earned * 10) / 10, max, counts, checks };
}
