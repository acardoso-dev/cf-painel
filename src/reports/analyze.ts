// Analisador: transforma as linhas agregadas no modelo do relatório. Separa o que o WAF mitigou do que não mitigou,
// explica o motivo de cada falha de mitigação e liga cada achado a uma ação de correção (borda e aplicação).

import { CHALLENGE_SOLVED, FLAG, PASS_ACTIONS } from "../hunting";
import { tr } from "../i18n";
import { cleanLabel, maskText, normPath, safeQuery } from "./mask";
import type { Raw } from "./aggregate";
import type { CategoryId, Delta, Evidence, Finding, ReasonId, ReportModel } from "./types";

type R = Record<string, any>;
const num = (v: unknown) => Number(v ?? 0) || 0;

export const delta = (cur: number, prev: number): Delta => ({
  cur, prev, pct: prev > 0 ? Math.round(((cur - prev) / prev) * 1000) / 10 : cur > 0 ? null : 0,
});
const pctOf = (a: number, b: number) => (b > 0 ? Math.round((a / b) * 1000) / 10 : null);

// ---------------------------------------------------------------- categorias

export const CATEGORY_ORDER: CategoryId[] = ["sqli", "rce", "xss", "ssrf", "traversal", "auth", "ratelimit", "bots", "recon", "managed", "other"];

export function categoryLabel(id: CategoryId): string {
  switch (id) {
    case "sqli": return tr("SQL Injection (SQLi)");
    case "rce": return tr("Execução de comandos (RCE) e injeções");
    case "xss": return tr("Cross-Site Scripting (XSS)");
    case "ssrf": return tr("SSRF e metadados de nuvem");
    case "traversal": return tr("Path Traversal");
    case "auth": return tr("Força bruta e credenciais (login)");
    case "ratelimit": return tr("Anomalias de API, rate limit e DDoS L7");
    case "bots": return tr("Bots, scraping e scanners");
    case "recon": return tr("Reconhecimento (arquivos e painéis sensíveis)");
    case "managed": return tr("Regras gerenciadas (sem sinal de ataque)");
    default: return tr("Outros");
  }
}

const SQLI_TOK = new Set(["union select", "union all select", "information_schema", "sleep(", "benchmark(", "load_file(", "into outfile",
  "' or '1'='1", "\" or \"1\"=\"1", " or 1=1", "waitfor delay", "extractvalue(", "updatexml(", "pg_sleep(", "xp_cmdshell"]);
const SSRF_TOK = new Set(["file://", "gopher://", "php://", "data:text/html", "dict://", "expect://", "phar://"]);

/** Uma categoria por evento (a primeira que casar), para a soma das categorias fechar com o total. */
export function catOf(r: R): CategoryId {
  const f = num(r.f);
  const has = (b: number) => (f & b) !== 0;
  const tok = String(r.ptok ?? "");
  const src = String(r.src ?? "").toLowerCase();
  if (num(r.sq) || SQLI_TOK.has(tok) || has(FLAG.NOSQLI)) return "sqli";
  if (num(r.rc) || has(FLAG.CMD_EXEC) || has(FLAG.WEBSHELL) || has(FLAG.DOWNLOAD) || has(FLAG.CRLF) || (has(FLAG.PAYLOAD) && !SSRF_TOK.has(tok))) return "rce";
  if (num(r.xs) || has(FLAG.XSS)) return "xss";
  if (has(FLAG.CLOUD_META) || has(FLAG.OAST) || SSRF_TOK.has(tok)) return "ssrf";
  if (has(FLAG.TRAVERSAL)) return "traversal";
  if (has(FLAG.LEAKED_CRED) || has(FLAG.LOGIN)) return "auth";
  if (has(FLAG.RATE_LIMIT) || has(FLAG.L7DDOS) || src.includes("ratelimit") || src.includes("l7ddos")) return "ratelimit";
  if (has(FLAG.SCANNER_UA) || has(FLAG.IP_SCAN) || has(FLAG.BOT_LOW) || has(FLAG.TOR) || has(FLAG.GENERIC_UA) || /bot|uablock/.test(src)) return "bots";
  if (has(FLAG.SENSITIVE) || has(FLAG.SECRETS) || has(FLAG.REMOTE_SVC) || has(FLAG.FINGERPRINT) || has(FLAG.OBFUSCATION) || has(FLAG.OPEN_REDIRECT)) return "recon";
  if (src.includes("waf") || src.includes("managed")) return "managed";
  return "other";
}

// ---------------------------------------------------------------- motivos de falha de mitigação

type AClass = "m" | "l" | "p" | "s" | "o";
const PASS_SET = new Set<string>(PASS_ACTIONS);
const SOLVED_SET = new Set<string>(CHALLENGE_SOLVED);
const aclassOf = (action: string): AClass => (action === "log" ? "l" : PASS_SET.has(action) ? "p" : SOLVED_SET.has(action) ? "s" : "o");

/** Categorias em que o problema é falha de proteção (payload passou); nas demais, a correção é na aplicação. */
const PAYLOAD_CATS = new Set<CategoryId>(["sqli", "rce", "xss", "ssrf", "traversal", "bots", "ratelimit"]);

export function reasonOf(ac: AClass, ob: number, cat: CategoryId): ReasonId {
  if (ac === "l") return "detect_mode";
  if (ac === "p") return "exception";
  if (ac === "s") return "challenge_solved";
  if (ob === 2 || ob === 5) return PAYLOAD_CATS.has(cat) ? "evasion" : "outside_waf";
  return "rejected_by_origin";
}

function reasonText(id: ReasonId) {
  switch (id) {
    case "detect_mode": return { label: tr("Regra em modo detecção (Log/Count)"), explain: tr("A regra reconheceu o tráfego, mas só registrou: não foi promovida para Block ou Challenge.") };
    case "exception": return { label: tr("Exceção (Skip/Allow) cobrindo tráfego suspeito"), explain: tr("Uma regra de exceção dispensou o WAF para esse tráfego.") };
    case "challenge_solved": return { label: tr("Desafio resolvido por cliente suspeito"), explain: tr("O cliente resolveu o desafio e seguiu para a aplicação (bot que passou).") };
    case "evasion": return { label: tr("Falso negativo ou evasão (origem respondeu 2xx/5xx)"), explain: tr("O payload não foi bloqueado e a aplicação respondeu: regra ausente, fraca ou contornada.") };
    case "outside_waf": return { label: tr("Falha fora do escopo do WAF (configuração, autenticação, lógica)"), explain: tr("Rota ou arquivo sensível respondeu, ou o problema é de autenticação e lógica de negócio: a correção é na aplicação.") };
    default: return { label: tr("Não mitigado, mas recusado pela origem (3xx/4xx)"), explain: tr("Passou pelo WAF sem bloqueio, mas a aplicação recusou; risco baixo, apenas monitorar.") };
  }
}
const REASON_ORDER: ReasonId[] = ["evasion", "outside_waf", "detect_mode", "exception", "challenge_solved", "rejected_by_origin"];

// ---------------------------------------------------------------- achados

const SEV_LABEL = () => ({ 1: tr("Baixa"), 2: tr("Média"), 3: tr("Alta"), 4: tr("Crítica") } as const);
export const sevLabel = (n: number) => SEV_LABEL()[(Math.min(4, Math.max(1, n)) as 1 | 2 | 3 | 4)];
export const expLabel = (n: number) => (n >= 3 ? tr("Alta") : n === 2 ? tr("Média") : tr("Baixa"));
export const effLabel = (n: number) => (n >= 3 ? tr("Alto") : n === 2 ? tr("Médio") : tr("Baixo"));

function mk(f: Omit<Finding, "score" | "priority">): Finding {
  const score = f.severity * f.exposure;
  return { ...f, score, priority: score >= 9 ? "P1" : score >= 6 ? "P2" : score >= 3 ? "P3" : "P4" };
}

interface CatAgg { n: number; mit: number; mon: number; esc: number; reach: number }

function categoryFinding(id: CategoryId, a: CatAgg): Finding | null {
  if (a.esc <= 0) return null;
  const reached = a.reach > 0;
  const exposure = reached ? 3 : 2;
  const detail = tr("{0} evento(s) suspeito(s) sem bloqueio; {1} chegaram à aplicação (resposta 2xx/5xx).", [a.esc, a.reach]);
  const base = { id: `cat_${id}`, events: a.esc, detail, exposure: exposure as 2 | 3 };
  switch (id) {
    case "sqli": return mk({ ...base, title: tr("SQL Injection chegando à aplicação"), severity: reached ? 4 : 3, effort: 2, owners: ["SecOps", "Dev"],
      impact: tr("Vazamento ou adulteração de dados do banco e, em casos graves, tomada do servidor."),
      waf: tr("Colocar o Managed Ruleset (OWASP) em Block e criar regra personalizada com o score de SQLi (cf.waf.score.sqli) baixo, quando o plano oferecer o WAF Attack Score."),
      app: tr("Consultas parametrizadas (prepared statements/ORM), validação de esquema nas entradas, banco com privilégio mínimo e erros de SQL nunca devolvidos ao cliente."),
      validate: tr("Reenviar um payload de teste em homologação: o WAF responde 403 e a aplicação, mesmo sem WAF, não devolve dados nem erro de SQL.") });
    case "rce": return mk({ ...base, title: tr("Injeção de comandos e execução remota (RCE) sem bloqueio"), severity: reached ? 4 : 3, effort: 2, owners: ["SecOps", "Dev", "Infra"],
      impact: tr("Execução de código no servidor: comprometimento do ambiente e movimentação lateral."),
      waf: tr("Bloquear os padrões de comando, Log4Shell e desserialização com regra personalizada (cf.waf.score.rce quando disponível) e conferir se o Managed Ruleset está em Block."),
      app: tr("Eliminar chamadas de shell com entrada do usuário, atualizar frameworks e bibliotecas vulneráveis (Log4j, Spring, etc.), desativar desserialização insegura e segmentar a rede da aplicação."),
      validate: tr("Teste de injeção em homologação não executa comando; pacotes afetados na versão corrigida; eventos deixam de chegar com 2xx/5xx.") });
    case "xss": return mk({ ...base, title: tr("XSS (script injetado) sem bloqueio"), severity: reached ? 3 : 2, effort: 2, owners: ["SecOps", "Dev"],
      impact: tr("Roubo de sessão e ações em nome do usuário; dano de reputação."),
      waf: tr("Ativar o ruleset gerenciado em Block e regra personalizada com o score de XSS (cf.waf.score.xss) baixo, quando o plano oferecer."),
      app: tr("Encoding contextual na saída, sanitização de HTML, Content-Security-Policy restritiva e cookies com HttpOnly e SameSite."),
      validate: tr("Payload de teste aparece escapado na página; o cabeçalho CSP está presente; o WAF bloqueia a variante de teste.") });
    case "ssrf": return mk({ ...base, title: tr("SSRF e acesso a metadados de nuvem sem bloqueio"), severity: reached ? 4 : 3, effort: 2, owners: ["SecOps", "Dev", "Infra"],
      impact: tr("Roubo de credenciais de nuvem e acesso a serviços internos."),
      waf: tr("Bloquear na URI e nos parâmetros os endereços de metadados (169.254.169.254, metadata.google.internal) e esquemas file://, gopher://, dict://."),
      app: tr("Lista de destinos permitidos para requisições do servidor, IMDSv2 (ou bloqueio do endereço de metadados) e validação de URLs antes de qualquer busca remota."),
      validate: tr("A aplicação recusa URLs internas e de metadados; um teste de SSRF em homologação não retorna conteúdo interno.") });
    case "traversal": return mk({ ...base, title: tr("Path Traversal sem bloqueio"), severity: reached ? 3 : 2, effort: 2, owners: ["SecOps", "Dev"],
      impact: tr("Leitura de arquivos do servidor, como código-fonte e segredos."),
      waf: tr("Bloquear ../ e suas variações codificadas (%2e%2e%2f, %252e) nos caminhos e parâmetros."),
      app: tr("Canonizar o caminho antes de abrir arquivos, usar lista de arquivos permitidos e rodar o processo com acesso mínimo ao sistema de arquivos."),
      validate: tr("Requisição com ../ em homologação retorna 400/403 e não lê arquivos fora do diretório permitido.") });
    case "auth": return mk({ ...base, title: tr("Força bruta e credenciais vazadas chegando ao login"), severity: reached ? 3 : 2, effort: 2, owners: ["SecOps", "Dev"],
      impact: tr("Tomada de contas (account takeover) e fraude."),
      waf: tr("Rate limiting por IP e por caminho nas rotas de login, Leaked Credentials Detection em Challenge ou Block e Turnstile no formulário."),
      app: tr("MFA, bloqueio progressivo de tentativas, mensagens de erro uniformes e alerta de login suspeito."),
      validate: tr("Após N tentativas a rota responde 429 ou desafio; testes com credencial vazada são barrados.") });
    case "ratelimit": return mk({ ...base, title: tr("Rate limit e DDoS L7 sem bloqueio efetivo"), severity: 2, effort: 2, owners: ["SecOps", "Infra"],
      impact: tr("Indisponibilidade, custo de infraestrutura e abuso de API."),
      waf: tr("Ajustar limites por rota sensível, mudar a ação de Log para Block ou Challenge e revisar a sensibilidade da proteção DDoS HTTP."),
      app: tr("Cache nas rotas caras, timeouts e filas de proteção, paginação com limite máximo nas APIs."),
      validate: tr("Teste de carga controlado em homologação aciona o limite e a origem mantém latência estável.") });
    case "bots": return mk({ ...base, title: tr("Bots, scrapers e scanners passando"), severity: reached ? 2 : 1, effort: 2, owners: ["SecOps"],
      impact: tr("Scraping de conteúdo e preços, abuso de formulários e fraude automatizada."),
      waf: tr("Bloquear user-agents de scanners, ativar Bot Fight Mode ou Super Bot Fight (conforme o plano), rate limiting por IP e ASN e Turnstile em formulários."),
      app: tr("Paginação com limite, tokens anti-automação em fluxos sensíveis e monitoramento de padrões de coleta."),
      validate: tr("User-agent de scanner de teste recebe bloqueio; o volume de eventos de bot cai nas semanas seguintes.") });
    case "recon": return mk({ ...base, title: tr("Reconhecimento de arquivos e painéis sensíveis sem bloqueio"), severity: reached ? 3 : 2, effort: 1, owners: ["SecOps", "Infra"],
      impact: tr("Mapeamento da superfície de ataque para exploração posterior."),
      waf: tr("Regra personalizada bloqueando a lista de caminhos sensíveis (.env, .git, wp-config, backups, painéis administrativos) para quem não for da rede autorizada."),
      app: tr("Garantir que esses arquivos e painéis não existam no diretório publicado e que painéis fiquem atrás de VPN ou Cloudflare Access."),
      validate: tr("Acesso a /.env e a painéis retorna 403/404 de fora da rede autorizada.") });
    default: return null;
  }
}

// ---------------------------------------------------------------- relatório

export interface Period { kind: "weekly" | "monthly"; from: string; to: string; prevFrom: string; utcOffsetHours: number; lang: "pt" | "en" }

function fmtLocal(iso: string, off: number) {
  const d = new Date(Date.parse(iso) + off * 3600_000);
  const p = (n: number) => String(n).padStart(2, "0");
  return `${p(d.getUTCDate())}/${p(d.getUTCMonth() + 1)}/${d.getUTCFullYear()} ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}`;
}
const tzLabel = (off: number) => `UTC${off >= 0 ? "+" : "-"}${Math.abs(off)}`;

function countryName(code: string, lang: string): string {
  if (!code) return "—";
  if (code === "T1") return "Tor";
  if (code === "XX") return tr("Desconhecido");
  try { return new Intl.DisplayNames([lang === "en" ? "en" : "pt-BR"], { type: "region" }).of(code) || code; } catch { return code; }
}

export interface PostureLite { zone: string; score: number; grade: string; checks: { status: string; weight: number; group: string; title: string; fix?: string }[] }

export function buildModel(raw: Raw, per: Period, posture: PostureLite[], now = new Date()): Omit<ReportModel, "summary"> {
  const zname = new Map(raw.zones.map((z) => [z.id, z.name]));

  // ---- totais (período atual e anterior)
  const sum = (k: string) => raw.totals.reduce((a, r) => a + num(r[k]), 0);
  const totals = {
    events: delta(sum("ev"), sum("pev")),
    mitigated: delta(sum("mit"), sum("pmit")),
    monitored: delta(sum("mon"), sum("pmon")),
    passed: delta(sum("pass"), sum("ppass")),
    escaped: delta(sum("esc"), sum("pesc")),
    reached: delta(sum("reach"), sum("preach")),
    ips: delta(num(raw.ips.cur), num(raw.ips.prev)),
  };
  const mit = totals.mitigated.cur, esc = totals.escaped.cur;
  const efficacy = {
    pct: pctOf(mit, mit + esc),
    prevPct: pctOf(totals.mitigated.prev, totals.mitigated.prev + totals.escaped.prev),
    mitigated: mit, escaped: esc,
  };

  // ---- incidentes
  const incidents = { total: 0, open: 0, critical: 0, exposed: 0 };
  for (const r of raw.incidents) {
    const n = num(r.n);
    incidents.total += n;
    if (r.status !== "resolved") incidents.open += n;
    if (r.severity === "Crítica") incidents.critical += n;
    incidents.exposed += num(r.ex);
  }

  // ---- matriz: categorias e motivos
  const cats = new Map<CategoryId, CatAgg>(CATEGORY_ORDER.map((c) => [c, { n: 0, mit: 0, mon: 0, esc: 0, reach: 0 }]));
  const reasons = new Map<ReasonId, { events: number; reached: number }>(REASON_ORDER.map((r) => [r, { events: 0, reached: 0 }]));
  let secrets200 = 0, err5xx = 0, solved = 0;
  for (const r of raw.matrix) {
    const n = num(r.n), ac = String(r.ac) as AClass, ob = num(r.ob), susp = num(r.susp) > 0;
    const cat = catOf(r);
    const a = cats.get(cat)!;
    a.n += n;
    if (ac === "m") a.mit += n;
    if (ac === "l") a.mon += n;
    if (susp && ac !== "m") {
      a.esc += n;
      const reach = ob === 2 || ob === 5;
      if (reach) a.reach += n;
      const reason = reasonOf(ac, ob, cat);
      const x = reasons.get(reason)!;
      x.events += n;
      if (reach) x.reached += n;
      if (ob === 5) err5xx += n;
      if (ac === "s") solved += n;
      if (ob === 2 && (num(r.f) & (FLAG.SECRETS | FLAG.SENSITIVE | FLAG.WEBSHELL)) !== 0) secrets200 += n;
    }
  }
  const categories = CATEGORY_ORDER.map((id) => {
    const a = cats.get(id)!;
    return { id, label: categoryLabel(id), events: a.n, mitigated: a.mit, monitored: a.mon, escaped: a.esc, reached: a.reach };
  }).filter((c) => c.events > 0).sort((a, b) => b.events - a.events);

  const unTotal = [...reasons.values()].reduce((s, x) => s + x.events, 0);
  const unReached = [...reasons.values()].reduce((s, x) => s + x.reached, 0);
  const reasonList = REASON_ORDER.map((id) => ({ id, ...reasonText(id), ...reasons.get(id)!, share: pctOf(reasons.get(id)!.events, unTotal) ?? 0 }))
    .filter((r) => r.events > 0);

  // ---- tendência diária (preenche dias sem evento)
  const byDay = new Map(raw.daily.map((r) => [String(r.day), r]));
  const daily: ReportModel["tech"]["daily"] = [];
  for (let t = Date.parse(per.from); t < Date.parse(per.to) && daily.length < 62; t += 86400_000) {
    const day = new Date(t + per.utcOffsetHours * 3600_000).toISOString().slice(0, 10);
    const r = byDay.get(day);
    const ev = num(r?.ev), m = num(r?.mit), mo = num(r?.mon), e = num(r?.esc);
    daily.push({ day, mitigated: m, monitored: mo, escaped: e, other: Math.max(0, ev - m - mo - e) });
  }

  // ---- rotas mais atacadas (rotas normalizadas, somando as variações)
  const ep = new Map<string, ReportModel["tech"]["endpoints"][number]>();
  for (const r of raw.endpoints) {
    const host = cleanLabel(r.host, 60), method = cleanLabel(r.method || "?", 8), path = normPath(r.path);
    const k = `${host}|${method}|${path}`;
    const x = ep.get(k) ?? { host, method, path, events: 0, mitigated: 0, escaped: 0, reached: 0 };
    x.events += num(r.n); x.mitigated += num(r.mit); x.escaped += num(r.esc); x.reached += num(r.reach);
    ep.set(k, x);
  }
  const endpoints = [...ep.values()].sort((a, b) => b.events - a.events).slice(0, 12);

  const countries = raw.countries.slice(0, 8).map((r) => ({ code: String(r.c || "—"), name: countryName(String(r.c || ""), per.lang), events: num(r.n), escaped: num(r.esc) }));
  const asns = raw.asns.slice(0, 8).map((r) => ({ asn: String(r.asn || "—"), desc: cleanLabel(r.d || "", 48), events: num(r.n), escaped: num(r.esc) }));

  // ---- evidências sanitizadas
  const evMap = new Map<string, Evidence>();
  for (const r of raw.evidence) {
    const cat = catOf(r);
    const ob = num(r.os) >= 500 ? 5 : num(r.os) >= 400 ? 4 : num(r.os) >= 300 ? 3 : num(r.os) >= 200 ? 2 : 0;
    const reason = reasonOf(aclassOf(String(r.action)), ob, cat);
    const host = cleanLabel(r.host, 50), method = cleanLabel(r.method || "?", 8), path = normPath(r.path, 70);
    const rule = cleanLabel(r.rd || r.rule_id || "—", 60);
    const k = `${host}|${method}|${path}|${r.action}|${rule}|${num(r.os)}`;
    const x = evMap.get(k);
    if (x) { x.events += num(r.n); continue; }
    evMap.set(k, {
      host, method, path, query: safeQuery(r.q), rule, action: String(r.action || "—").replace(/^\w*Solved$/, "challengeSolved").replace(/[^\w.-]/g, "").slice(0, 40) || "—",
      originStatus: num(r.os) > 0 ? String(num(r.os)) : "—", events: num(r.n),
      match: maskText(String(r.hm || "").split(",").slice(0, 3).join(", "), 60), category: cat, reason,
    });
  }
  const evidence = [...evMap.values()].sort((a, b) => b.events - a.events).slice(0, 12);

  // ---- regras em modo log e exceções
  const mapRule = (kind: "log" | "skip") => (r: R) => ({
    rule: cleanLabel(r.rd || r.rule_id, 70), source: cleanLabel(r.src || "—", 24), events: num(r.n), suspicious: num(r.susp), reached: num(r.reach), kind,
  });
  const rules = [...raw.logRules.map(mapRule("log")), ...raw.skipRules.map(mapRule("skip"))];

  // ---- exposição direta à origem (indicador por DNS; eventos não medem isso)
  const uphosts = [...new Set(raw.unproxied.map((u) => u.name))];
  const originExposure = {
    count: uphosts.length, hosts: uphosts.slice(0, 6),
    note: uphosts.length
      ? tr("{0} registro(s) DNS de aplicação sem proxy da Cloudflare: o tráfego para eles ignora o WAF e revela o IP da origem.", [uphosts.length])
      : tr("Nenhum registro de aplicação sem proxy encontrado. Acesso direto pelo IP da origem não é medido pelos eventos do WAF: confirme a restrição aos IPs da Cloudflare."),
  };

  // ---- postura (somente falhas relevantes)
  const posturePart = posture.map((p) => ({
    zone: p.zone, score: p.score, grade: p.grade,
    fails: p.checks.filter((c) => (c.status === "fail" || (c.status === "warn" && c.weight >= 4)) && ["waf", "tls", "acesso", "dns"].includes(c.group))
      .slice(0, 5).map((c) => ({ title: c.title, fix: c.fix ?? "" })),
  }));

  // ---- achados
  const findings: Finding[] = [];
  for (const id of CATEGORY_ORDER) {
    const f = categoryFinding(id, cats.get(id)!);
    if (f) findings.push(f);
  }
  const logRules = rules.filter((r) => r.kind === "log"), skipRules = rules.filter((r) => r.kind === "skip");
  const logEv = logRules.reduce((s, r) => s + r.suspicious, 0), logReach = logRules.reduce((s, r) => s + r.reached, 0);
  if (logEv > 0) findings.push(mk({
    id: "log_mode", title: tr("Regras em modo detecção (Log) com tráfego suspeito"), events: logEv, severity: logReach > 0 ? 3 : 2, exposure: logReach > 0 ? 3 : 2, effort: 1,
    owners: ["SecOps"], impact: tr("O WAF reconhece o ataque, mas não o impede: o risco é conhecido e continua aberto."),
    detail: tr("{0} evento(s) suspeito(s) em {1} regra(s) só de log ({2} chegaram à aplicação). Principais: {3}.", [logEv, logRules.length, logReach, logRules.slice(0, 3).map((r) => r.rule).join("; ")]),
    waf: tr("Promover essas regras de Log para Block (ou Managed Challenge) depois de validar falsos positivos nos últimos 7 dias; deixar em Log apenas regras novas, por prazo definido."),
    validate: tr("Eventos das regras passam a sair com ação Block e o volume de falsos positivos nas 48 h seguintes é aceitável.") }));
  const skipEv = skipRules.reduce((s, r) => s + r.suspicious, 0);
  if (skipEv > 0) findings.push(mk({
    id: "skip_exception", title: tr("Exceções (Skip/Allow) deixando passar tráfego suspeito"), events: skipEv, severity: 3, exposure: 3, effort: 1,
    owners: ["SecOps"], impact: tr("Tráfego malicioso entra sem inspeção, em geral por uma exceção ampla demais."),
    detail: tr("{0} evento(s) suspeito(s) cobertos por {1} regra(s) de exceção. Principais: {2}.", [skipEv, skipRules.length, skipRules.slice(0, 3).map((r) => r.rule).join("; ")]),
    waf: tr("Restringir as expressões das exceções (IP, ASN e caminho específicos), remover as amplas e registrar um prazo de validade para cada uma."),
    validate: tr("O tráfego suspeito das mesmas fontes volta a ser bloqueado e as exceções restantes têm dono e justificativa.") }));
  if (solved > 0) findings.push(mk({
    id: "challenge_solved", title: tr("Desafios resolvidos por clientes suspeitos"), events: solved, severity: 2, exposure: 2, effort: 2,
    owners: ["SecOps"], impact: tr("Automação que resolve o desafio consegue usar o site como um usuário legítimo."),
    detail: tr("{0} evento(s) suspeito(s) de clientes que resolveram o desafio e chegaram à aplicação.", [solved]),
    waf: tr("Trocar desafio por Block para Bot Score baixo e classes de IP de scanner, combinar com rate limiting por IP e ASN e usar Turnstile nos formulários."),
    validate: tr("A taxa de desafios resolvidos por clientes suspeitos cai e o tráfego de origem automatizada passa a ser bloqueado.") }));
  if (secrets200 > 0) findings.push(mk({
    id: "secrets_200", title: tr("Arquivos e painéis sensíveis respondendo com sucesso (2xx)"), events: secrets200, severity: 4, exposure: 3, effort: 1,
    owners: ["Dev", "Infra", "SecOps"], impact: tr("Exposição de segredos, configuração ou painéis administrativos: risco imediato de vazamento."),
    detail: tr("{0} requisição(ões) a caminhos sensíveis (.env, .git, wp-config, painéis…) foram respondidas com 2xx pela origem.", [secrets200]),
    waf: tr("Bloquear já esses caminhos na borda enquanto a origem é corrigida."),
    app: tr("Remover os arquivos do diretório publicado, restringir painéis por VPN ou Cloudflare Access e trocar todas as credenciais que estavam nesses arquivos."),
    validate: tr("Os mesmos caminhos retornam 403/404 e nenhum segredo exposto continua válido (chaves rotacionadas).") }));
  if (err5xx > 0) findings.push(mk({
    id: "origin_5xx", title: tr("Payloads suspeitos causando erro 5xx na origem"), events: err5xx, severity: 3, exposure: 3, effort: 2,
    owners: ["Dev", "SecOps"], impact: tr("Erros não tratados indicam validação fraca e podem expor stack traces, versões e caminhos internos."),
    detail: tr("{0} requisição(ões) suspeita(s) terminaram em erro 5xx da origem.", [err5xx]),
    waf: tr("Criar regra personalizada (virtual patching) para o padrão e as rotas afetados."),
    app: tr("Tratar exceções com resposta genérica (sem stack trace), validar as entradas e corrigir a causa do erro."),
    validate: tr("A mesma requisição passa a retornar 4xx ou 403 e as respostas não trazem stack trace nem detalhes internos.") }));
  if (originExposure.count > 0) findings.push(mk({
    id: "origin_exposure", title: tr("Origem acessível sem passar pelo WAF"), events: 0, severity: 3, exposure: 3, effort: 2,
    owners: ["Infra", "SecOps"], impact: tr("Quem descobre o IP da origem ataca direto, sem nenhuma proteção da borda."),
    detail: originExposure.note + (originExposure.hosts.length ? ` ${tr("Exemplos: {0}.", [originExposure.hosts.slice(0, 4).join(", ")])}` : ""),
    waf: tr("Ligar o proxy (nuvem laranja) nos registros de aplicação ou confirmar que o DNS-only é intencional."),
    app: tr("Aceitar na origem apenas os IPs da Cloudflare e usar Authenticated Origin Pulls (mTLS) ou Cloudflare Tunnel; trocar o IP da origem se ele já foi exposto."),
    validate: tr("Uma requisição direta ao IP da origem é recusada; o acesso só funciona pela Cloudflare.") }));
  const gaps = posturePart.flatMap((p) => p.fails.map((f) => ({ zone: p.zone, ...f })));
  if (gaps.length) findings.push(mk({
    id: "posture_gaps", title: tr("Lacunas de configuração de segurança nas zonas"), events: 0, severity: 2, exposure: 2, effort: 1,
    owners: ["SecOps", "Infra"], impact: tr("Configurações fracas (TLS, WAF, limitação de taxa) ampliam a superfície de ataque."),
    detail: tr("{0} item(ns) abaixo do esperado. Principais: {1}.", [gaps.length, gaps.slice(0, 4).map((g) => `${g.zone}: ${g.title}`).join("; ")]),
    waf: gaps.slice(0, 3).map((g) => g.fix).filter(Boolean).join(" ") || undefined,
    validate: tr("A nota de postura das zonas sobe e os itens deixam de aparecer na aba Postura.") }));
  // Itens fora do alcance do WAF só entram quando há indício nos dados.
  const apiHits = endpoints.filter((e) => /\/(api|v\d+|graphql)\b/i.test(e.path) && e.reached > 0);
  const authReach = cats.get("auth")!.reach;
  if (apiHits.length || authReach > 0) findings.push(mk({
    id: "outside_scope", title: tr("Autorização e autenticação a validar na aplicação (fora do alcance do WAF)"), events: apiHits.reduce((s, e) => s + e.reached, 0) + authReach, severity: 3, exposure: 2, effort: 3,
    owners: ["Dev", "SecOps"], impact: tr("Falhas de autorização por objeto (BOLA/IDOR) e de autenticação permitem acesso a dados de outros usuários sem nenhum payload malicioso."),
    detail: tr("Rotas de API e de login receberam tráfego suspeito que chegou à aplicação. O WAF não enxerga regra de negócio: o indício precisa ser confirmado por teste."),
    waf: tr("Se o plano permitir, usar API Shield (validação de esquema e mTLS) nas rotas de API."),
    app: tr("Revisar o controle de acesso por objeto no servidor (BOLA/IDOR), exigir autorização em toda rota, e executar DAST ou pentest autenticado nas rotas listadas."),
    validate: tr("Teste autenticado com usuário A não acessa recursos do usuário B; pentest sem achados críticos nessas rotas.") }));

  findings.sort((a, b) => b.score - a.score || b.events - a.events || a.effort - b.effort);

  const byZone = raw.totals.map((r) => {
    const m = num(r.mit), e = num(r.esc);
    return { zone: zname.get(String(r.zone)) ?? String(r.zone), events: num(r.ev), mitigated: m, escaped: e, reached: num(r.reach), efficacy: pctOf(m, m + e) };
  }).sort((a, b) => b.events - a.events);

  const title = per.kind === "weekly" ? tr("Relatório Semanal de Segurança do WAF") : tr("Relatório Mensal de Segurança do WAF");
  const zones = raw.zones.map((z) => z.name);
  const model: Omit<ReportModel, "summary"> = {
    meta: {
      kind: per.kind, title, from: per.from, to: per.to, prevFrom: per.prevFrom, prevTo: per.from, generatedAt: now.toISOString(),
      scope: zones.length === 1 ? zones[0] : tr("{0} zonas", [zones.length]), zones, lang: per.lang, utcOffsetHours: per.utcOffsetHours,
      periodLabel: `${fmtLocal(per.from, per.utcOffsetHours)} – ${fmtLocal(per.to, per.utcOffsetHours)} (${tzLabel(per.utcOffsetHours)})`,
      prevLabel: `${fmtLocal(per.prevFrom, per.utcOffsetHours)} – ${fmtLocal(per.from, per.utcOffsetHours)}`,
    },
    exec: {
      totals, efficacy, incidents, byZone,
      risks: findings.slice(0, 5),
      plan: { short: findings.filter((f) => f.waf).slice(0, 6), medium: findings.filter((f) => f.app).slice(0, 6) },
    },
    tech: {
      daily, categories, endpoints, countries, asns,
      unmitigated: { total: unTotal, reached: unReached, reasons: reasonList, evidence, rules, originExposure },
      posture: posturePart, findings,
    },
    notes: [
      tr("Os números contam eventos de segurança registrados pelo WAF (amostrados pela Cloudflare), não o total de requisições da zona."),
      tr("\"Suspeito\" é um evento com sinal de ataque (padrão de payload, scanner, WAF Attack Score, credencial vazada, Tor, DDoS L7). \"Mitigado\" é bloqueio ou desafio emitido."),
      tr("\"Chegou à aplicação\" significa suspeito, sem bloqueio, e com resposta 2xx ou 5xx da origem."),
      tr("Eficácia = mitigados ÷ (mitigados + suspeitos sem bloqueio). Variações comparam com o período anterior de mesma duração."),
      tr("Exemplos de requisição mostram só rotas normalizadas e nomes de parâmetros; valores, cookies, tokens e dados pessoais são mascarados."),
    ],
  };
  return model;
}
