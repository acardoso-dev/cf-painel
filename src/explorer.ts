// Explorador de eventos (estilo Sentinel/KQL) sobre os eventos de segurança coletados.
//
// Segurança contra injeção de SQL:
//  - O texto da consulta NUNCA vira SQL. Ele passa por um tokenizador e um parser próprios e vira uma árvore.
//  - Nomes de coluna e operadores saem de um catálogo fechado (FIELDS); qualquer outro nome é rejeitado.
//  - Todo valor digitado vai para o D1 como parâmetro vinculado (?), nunca concatenado.
//  - Os únicos números colocados direto no SQL vêm do catálogo interno (máscaras de FLAG) ou de clampInt.
//  - Há limites de tamanho, de condições, de valores em listas e de profundidade.
//  - LIKE escapa %, _ e \ do valor digitado.

import type { Env } from "./env";
import { FLAG, MITIGATION_ACTIONS, sqlList } from "./hunting";
import { tr } from "./i18n";

// ---------------------------------------------------------------- catálogo

type Kind = "text" | "num" | "bool" | "list" | "time";
export interface FieldDef {
  name: string;
  kind: Kind;
  /** Expressão SQL (nunca vem do usuário). */
  sql: string;
  label: string;
  /** Pode ser usado em "resumir por". */
  group?: boolean;
  /** Coluna incluída na tabela de resultados por padrão. */
  show?: boolean;
}

const MIT_SQL = `(e.action IN (${sqlList(MITIGATION_ACTIONS)}))`;
const ORIGIN_SQL = "(e.origin_status BETWEEN 200 AND 299)";

export const FIELDS: FieldDef[] = [
  { name: "datetime", kind: "time", sql: "e.datetime", label: tr("Quando"), show: true },
  { name: "action", kind: "text", sql: "e.action", label: tr("Ação"), group: true, show: true },
  { name: "source", kind: "text", sql: "e.source", label: tr("Produto do WAF"), group: true },
  { name: "rule_id", kind: "text", sql: "e.rule_id", label: tr("ID da regra"), group: true },
  { name: "description", kind: "text", sql: "e.description", label: tr("Descrição da regra"), group: true },
  { name: "ip", kind: "text", sql: "e.client_ip", label: tr("IP"), group: true, show: true },
  { name: "asn", kind: "text", sql: "e.client_asn", label: tr("ASN"), group: true },
  { name: "asn_desc", kind: "text", sql: "e.client_asn_desc", label: tr("Operadora (ASN)"), group: true },
  { name: "country", kind: "text", sql: "e.country", label: tr("País"), group: true, show: true },
  { name: "host", kind: "text", sql: "e.host", label: tr("Host"), group: true, show: true },
  { name: "method", kind: "text", sql: "e.method", label: tr("Método"), group: true },
  { name: "path", kind: "text", sql: "e.path", label: tr("Caminho"), group: true, show: true },
  { name: "query", kind: "text", sql: "e.query", label: tr("Query string") },
  { name: "user_agent", kind: "text", sql: "e.user_agent", label: tr("User-agent"), group: true },
  { name: "edge_status", kind: "num", sql: "e.edge_status", label: tr("Status da borda"), group: true, show: true },
  { name: "origin_status", kind: "num", sql: "e.origin_status", label: tr("Status da origem"), group: true },
  { name: "attack_score", kind: "num", sql: "e.attack_score", label: tr("WAF Attack Score"), group: true },
  { name: "sqli_score", kind: "num", sql: "e.sqli_score", label: tr("Score SQLi") },
  { name: "xss_score", kind: "num", sql: "e.xss_score", label: tr("Score XSS") },
  { name: "rce_score", kind: "num", sql: "e.rce_score", label: tr("Score RCE") },
  { name: "bot_score", kind: "num", sql: "e.bot_score", label: tr("Bot Score"), group: true },
  { name: "ja4", kind: "text", sql: "e.ja4", label: tr("JA4"), group: true },
  { name: "ip_class", kind: "text", sql: "e.ip_class", label: tr("Classe do IP"), group: true },
  { name: "leaked_cred", kind: "text", sql: "e.leaked_cred", label: tr("Credencial vazada"), group: true },
  { name: "ray", kind: "text", sql: "e.ray_name", label: tr("Ray ID") },
  { name: "mitigated", kind: "bool", sql: MIT_SQL, label: tr("Mitigado (bloqueio ou desafio)"), show: true },
  { name: "origin_2xx", kind: "bool", sql: ORIGIN_SQL, label: tr("Origem respondeu 2xx") },
  { name: "mitre", kind: "list", sql: "e.mitre", label: tr("Técnica MITRE") },
  { name: "flag", kind: "list", sql: "e.hunt_flags", label: tr("Sinal de hunting") },
];

const BY_NAME = new Map(FIELDS.map((f) => [f.name, f]));

/** Nomes de sinais de hunting aceitos em `flag has ...` (derivados de FLAG, em minúsculas). */
const FLAG_BY_NAME = new Map<string, number>(Object.entries(FLAG).map(([k, v]) => [k.toLowerCase(), v]));
const MITRE_ID = /^T\d{4}(\.\d{3})?$/i;

export const OPERATORS: Record<Kind, string[]> = {
  text: ["==", "!=", "contains", "!contains", "startswith", "endswith", "in", "!in"],
  num: ["==", "!=", ">", ">=", "<", "<=", "in", "!in"],
  bool: ["==", "!="],
  list: ["has", "!has"],
  time: [">=", "<="],
};

// ---------------------------------------------------------------- limites

const MAX_QUERY_LEN = 1500;
const MAX_CONDITIONS = 25;
const MAX_IN_VALUES = 100;
const MAX_VALUE_LEN = 200;
const MAX_DEPTH = 6;

export class QueryError extends Error {}

// ---------------------------------------------------------------- tokenizador

type Tok =
  | { t: "lp" | "rp" | "comma" | "eof"; pos: number }
  | { t: "str"; v: string; pos: number }
  | { t: "word"; v: string; pos: number }
  | { t: "op"; v: string; pos: number };

function tokenize(src: string): Tok[] {
  if (src.length > MAX_QUERY_LEN) throw new QueryError(tr("Consulta longa demais (máximo {0} caracteres).", [MAX_QUERY_LEN]));
  const out: Tok[] = [];
  let i = 0;
  while (i < src.length) {
    const c = src[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === "(") { out.push({ t: "lp", pos: i }); i++; continue; }
    if (c === ")") { out.push({ t: "rp", pos: i }); i++; continue; }
    if (c === ",") { out.push({ t: "comma", pos: i }); i++; continue; }
    if (c === '"' || c === "'") {
      let j = i + 1;
      let v = "";
      for (; j < src.length; j++) {
        if (src[j] === "\\" && j + 1 < src.length) { v += src[j + 1]; j++; continue; }
        if (src[j] === c) break;
        v += src[j];
      }
      if (j >= src.length) throw new QueryError(tr("Aspas sem fechamento na posição {0}.", [i + 1]));
      if (v.length > MAX_VALUE_LEN) throw new QueryError(tr("Valor longo demais na posição {0} (máximo {1}).", [i + 1, MAX_VALUE_LEN]));
      if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(v)) throw new QueryError(tr("Caractere de controle na posição {0}.", [i + 1]));
      out.push({ t: "str", v, pos: i });
      i = j + 1;
      continue;
    }
    const sym = src.slice(i, i + 2);
    if (sym === "==" || sym === "!=" || sym === ">=" || sym === "<=") { out.push({ t: "op", v: sym, pos: i }); i += 2; continue; }
    if (c === ">" || c === "<") { out.push({ t: "op", v: c, pos: i }); i++; continue; }
    if (c === "!" && /^!(contains|in|has)\b/i.test(src.slice(i))) {
      const m = /^!(contains|in|has)/i.exec(src.slice(i))!;
      out.push({ t: "op", v: m[0].toLowerCase(), pos: i }); i += m[0].length; continue;
    }
    const m = /^[A-Za-z0-9_.:\/@*+\-]+/.exec(src.slice(i));
    if (m) { out.push({ t: "word", v: m[0], pos: i }); i += m[0].length; continue; }
    throw new QueryError(tr("Caractere não permitido \"{0}\" na posição {1}.", [c, i + 1]));
  }
  out.push({ t: "eof", pos: src.length });
  return out;
}

// ---------------------------------------------------------------- parser

export type Node =
  | { k: "and" | "or"; items: Node[] }
  | { k: "not"; item: Node }
  | { k: "cond"; field: FieldDef; op: string; values: (string | number | boolean | null)[] };

class Parser {
  private i = 0;
  conditions = 0;
  constructor(private toks: Tok[]) {}

  private peek() { return this.toks[this.i]; }
  private next() { return this.toks[this.i++]; }
  private isWord(t: Tok, w: string) { return t.t === "word" && t.v.toLowerCase() === w; }

  parse(): Node | null {
    if (this.peek().t === "eof") return null;
    const n = this.or(0);
    if (this.peek().t !== "eof") throw new QueryError(tr("Trecho inesperado na posição {0}.", [this.peek().pos + 1]));
    return n;
  }

  private or(depth: number): Node {
    const items = [this.and(depth)];
    while (this.isWord(this.peek(), "or")) { this.next(); items.push(this.and(depth)); }
    return items.length === 1 ? items[0] : { k: "or", items };
  }

  private and(depth: number): Node {
    const items = [this.unary(depth)];
    while (this.isWord(this.peek(), "and")) { this.next(); items.push(this.unary(depth)); }
    return items.length === 1 ? items[0] : { k: "and", items };
  }

  private unary(depth: number): Node {
    if (depth > MAX_DEPTH) throw new QueryError(tr("Parênteses aninhados demais."));
    const t = this.peek();
    if (this.isWord(t, "not")) { this.next(); return { k: "not", item: this.unary(depth + 1) }; }
    if (t.t === "lp") {
      this.next();
      const n = this.or(depth + 1);
      if (this.next().t !== "rp") throw new QueryError(tr("Faltou fechar parêntese."));
      return n;
    }
    return this.cond();
  }

  private value(field: FieldDef): string | number | boolean | null {
    const t = this.next();
    if (t.t !== "str" && t.t !== "word") throw new QueryError(tr("Esperado um valor na posição {0}.", [t.pos + 1]));
    const raw = t.v;
    if (raw.length > MAX_VALUE_LEN) throw new QueryError(tr("Valor longo demais na posição {0}.", [t.pos + 1]));
    if (t.t === "word" && raw.toLowerCase() === "null" && (field.kind === "text" || field.kind === "num")) return null;
    switch (field.kind) {
      case "num": {
        const n = Number(raw);
        if (t.t === "str" || raw.trim() === "" || !Number.isFinite(n)) throw new QueryError(tr("\"{0}\" não é número (campo {1}).", [raw, field.name]));
        return n;
      }
      case "bool": {
        const v = raw.toLowerCase();
        if (v === "true" || v === "sim" || v === "1") return true;
        if (v === "false" || v === "nao" || v === "não" || v === "0") return false;
        throw new QueryError(tr("{0} aceita true ou false.", [field.name]));
      }
      case "list": {
        if (field.name === "mitre") {
          if (!MITRE_ID.test(raw)) throw new QueryError(tr("Técnica inválida \"{0}\". Use o formato T1190 ou T1595.003.", [raw]));
          return raw.toUpperCase();
        }
        const bit = FLAG_BY_NAME.get(raw.toLowerCase());
        if (bit === undefined) throw new QueryError(tr("Sinal desconhecido \"{0}\". Opções: {1}.", [raw, [...FLAG_BY_NAME.keys()].join(", ")]));
        return raw.toLowerCase();
      }
      case "time": {
        const d = Date.parse(raw);
        if (!Number.isFinite(d)) throw new QueryError(tr("Data inválida \"{0}\". Use 2026-11-29T10:00:00Z.", [raw]));
        return new Date(d).toISOString();
      }
      default:
        return raw;
    }
  }

  private cond(): Node {
    if (++this.conditions > MAX_CONDITIONS) throw new QueryError(tr("Condições demais (máximo {0}).", [MAX_CONDITIONS]));
    const ft = this.next();
    if (ft.t !== "word") throw new QueryError(tr("Esperado o nome de um campo na posição {0}.", [ft.pos + 1]));
    const field = BY_NAME.get(ft.v.toLowerCase());
    if (!field) throw new QueryError(tr("Campo desconhecido \"{0}\". Campos: {1}.", [ft.v, FIELDS.map((f) => f.name).join(", ")]));

    const ot = this.next();
    let op: string;
    if (ot.t === "op") op = ot.v;
    else if (ot.t === "word" && ["contains", "startswith", "endswith", "in", "has"].includes(ot.v.toLowerCase())) op = ot.v.toLowerCase();
    else throw new QueryError(tr("Esperado um operador depois de \"{0}\" (posição {1}).", [field.name, ot.pos + 1]));
    if (!OPERATORS[field.kind].includes(op)) {
      throw new QueryError(tr("O operador \"{0}\" não serve para {1}. Use: {2}.", [op, field.name, OPERATORS[field.kind].join(", ")]));
    }

    if (op === "in" || op === "!in") {
      if (this.next().t !== "lp") throw new QueryError(tr("Depois de {0} use uma lista entre parênteses: (a, b, c).", [op]));
      const values: (string | number | boolean | null)[] = [];
      for (;;) {
        values.push(this.value(field));
        if (values.length > MAX_IN_VALUES) throw new QueryError(tr("Lista longa demais (máximo {0} valores).", [MAX_IN_VALUES]));
        const t = this.next();
        if (t.t === "comma") continue;
        if (t.t === "rp") break;
        throw new QueryError(tr("Esperado \",\" ou \")\" na posição {0}.", [t.pos + 1]));
      }
      return { k: "cond", field, op, values };
    }
    return { k: "cond", field, op, values: [this.value(field)] };
  }
}

export function parseQuery(src: string): Node | null {
  return new Parser(tokenize(src)).parse();
}

// ---------------------------------------------------------------- compilação para SQL parametrizado

const likeEscape = (s: string) => s.replace(/[\\%_]/g, (m) => `\\${m}`);

function compile(n: Node, args: unknown[]): string {
  switch (n.k) {
    case "and": return `(${n.items.map((x) => compile(x, args)).join(" AND ")})`;
    case "or": return `(${n.items.map((x) => compile(x, args)).join(" OR ")})`;
    case "not": return `(NOT ${compile(n.item, args)})`;
    case "cond": return compileCond(n, args);
  }
}

function compileCond(n: Extract<Node, { k: "cond" }>, args: unknown[]): string {
  const { field, op, values } = n;
  const col = field.sql;
  const v = values[0];

  if (field.kind === "bool") {
    // A expressão já é booleana; nunca vem do usuário.
    const truth = op === "==" ? v === true : v === false;
    return truth ? `COALESCE(${col}, 0) = 1` : `COALESCE(${col}, 0) = 0`;
  }
  if (field.kind === "list") {
    const neg = op === "!has";
    let c: string;
    if (field.name === "mitre") {
      args.push(String(v));
      c = `instr(',' || COALESCE(${col}, '') || ',', ',' || ? || ',') > 0`;
    } else {
      const bit = FLAG_BY_NAME.get(String(v))!; // número do catálogo interno, não do usuário
      c = `(COALESCE(${col}, 0) & ${Math.trunc(bit)}) > 0`;
    }
    return neg ? `NOT (${c})` : c;
  }
  if (field.kind === "time") {
    args.push(String(v));
    return `${col} ${op === ">=" ? ">=" : "<="} ?`;
  }

  if (op === "in" || op === "!in") {
    const real = values.filter((x) => x !== null);
    const parts: string[] = [];
    if (real.length) {
      real.forEach((x) => args.push(x));
      parts.push(field.kind === "text" ? `${col} COLLATE NOCASE IN (${real.map(() => "?").join(",")})` : `${col} IN (${real.map(() => "?").join(",")})`);
    }
    if (values.some((x) => x === null)) parts.push(`${col} IS NULL`);
    const c = `(${parts.join(" OR ")})`;
    return op === "!in" ? `(NOT COALESCE(${c}, 0))` : c;
  }

  if (v === null) return op === "==" ? `${col} IS NULL` : `${col} IS NOT NULL`;

  switch (op) {
    case "==": args.push(v); return field.kind === "text" ? `${col} = ? COLLATE NOCASE` : `${col} = ?`;
    case "!=": args.push(v); return field.kind === "text" ? `(${col} IS NULL OR ${col} != ? COLLATE NOCASE)` : `(${col} IS NULL OR ${col} != ?)`;
    case ">": case ">=": case "<": case "<=": args.push(v); return `${col} ${op} ?`;
    case "contains": args.push(`%${likeEscape(String(v))}%`); return `${col} LIKE ? ESCAPE '\\'`;
    case "!contains": args.push(`%${likeEscape(String(v))}%`); return `(${col} IS NULL OR ${col} NOT LIKE ? ESCAPE '\\')`;
    case "startswith": args.push(`${likeEscape(String(v))}%`); return `${col} LIKE ? ESCAPE '\\'`;
    case "endswith": args.push(`%${likeEscape(String(v))}`); return `${col} LIKE ? ESCAPE '\\'`;
  }
  throw new QueryError(tr("Operador não suportado: {0}", [op]));
}

/** Cláusula WHERE completa: zona + período (sempre) + a consulta do usuário (parametrizada). */
export function buildWhere(zoneId: string, hours: number, q: string): { sql: string; args: unknown[]; query: string } {
  const args: unknown[] = [zoneId, new Date(Date.now() - hours * 3600_000).toISOString()];
  const ast = parseQuery(q.trim());
  const sql = ["e.zone_id = ?", "e.datetime >= ?"];
  if (ast) sql.push(compile(ast, args));
  return { sql: sql.join(" AND "), args, query: q.trim() };
}

// ---------------------------------------------------------------- consultas prontas

export interface SavedQuery { id: string; name: string; description: string; query: string; builtin: boolean }

export const BUILTIN_QUERIES: Omit<SavedQuery, "builtin">[] = [
  { id: "b-pass-2xx", name: tr("Passes com origem 2xx"), description: tr("Mitigação não aconteceu e a origem respondeu com sucesso."), query: "mitigated == false and origin_2xx == true" },
  { id: "b-attack-pass", name: tr("Attack Score baixo que passou"), description: tr("WAF apontou ataque (1 a 20) e a requisição não foi mitigada."), query: "attack_score <= 20 and mitigated == false" },
  { id: "b-payload", name: tr("Payloads de exploração (T1190)"), description: tr("SQLi, Log4j, SSRF e path traversal na URI."), query: "mitre has T1190" },
  { id: "b-cmd", name: tr("Injeção de comando (T1059)"), description: tr("Comandos de shell e scripts na URI ou RCE Score baixo."), query: "mitre has T1059 or mitre has T1059.007" },
  { id: "b-secrets", name: "Busca por segredos (T1552)", description: tr(".env, chaves, wp-config e metadados de nuvem."), query: "mitre has T1552.001 or mitre has T1552.005" },
  { id: "b-webshell", name: "Web shells (T1505.003)", description: tr("Acesso a backdoors conhecidos."), query: "mitre has T1505.003" },
  { id: "b-leaked", name: "Credenciais vazadas (T1078)", description: tr("Login com credencial presente em vazamentos."), query: "mitre has T1078" },
  { id: "b-tor", name: tr("Origem Tor"), description: tr("IPs classificados como Tor pela Cloudflare."), query: "ip_class == tor or country == T1" },
  { id: "b-bot", name: tr("Bot Score baixo"), description: tr("Tráfego automatizado (1 a 29)."), query: "bot_score >= 1 and bot_score <= 29" },
  { id: "b-scanner", name: "Scanners conhecidos (T1595)", description: tr("Ferramentas de varredura e IPs de scan."), query: "mitre has T1595.002 or mitre has T1595.003" },
  { id: "b-login", name: tr("Eventos em login"), description: tr("Caminhos de autenticação."), query: "flag has login" },
  { id: "b-ddos", name: "DDoS L7 e rate limiting", description: tr("Produtos de proteção contra volume."), query: "source in (l7ddos, rateLimit)" },
];

// ---------------------------------------------------------------- execução

const clamp = (v: string | null, def: number, min: number, max: number) => {
  const n = Number(v);
  return Number.isFinite(n) && v !== null && v !== "" ? Math.min(Math.max(Math.floor(n), min), max) : def;
};

export interface ExploreOpts { hours: number; q: string; limit: number; offset: number; sort: string; dir: "ASC" | "DESC"; by: string | null }

export function exploreOpts(p: URLSearchParams): ExploreOpts {
  const sortField = BY_NAME.get((p.get("sort") || "datetime").toLowerCase());
  const sortable = sortField && (sortField.kind === "text" || sortField.kind === "num" || sortField.kind === "time" || sortField.kind === "bool");
  const by = (p.get("by") || "").toLowerCase();
  const byField = BY_NAME.get(by);
  return {
    hours: clamp(p.get("hours"), 24, 1, 24 * 365),
    q: (p.get("q") || "").slice(0, MAX_QUERY_LEN + 1),
    limit: clamp(p.get("limit"), 100, 1, 500),
    offset: clamp(p.get("offset"), 0, 0, 100_000),
    sort: sortable ? sortField!.name : "datetime",
    dir: (p.get("dir") || "").toLowerCase() === "asc" ? "ASC" : "DESC",
    by: by === "mitre" ? "mitre" : byField?.group ? byField.name : null,
  };
}

const COLUMNS = `e.datetime, e.ray_name, e.action, e.source, e.rule_id, e.description, e.client_ip, e.client_asn,
  e.client_asn_desc, e.country, e.host, e.method, e.path, e.query, e.user_agent, e.edge_status, e.origin_status,
  e.attack_score, e.sqli_score, e.xss_score, e.rce_score, e.bot_score, e.ja4, e.ip_class, e.leaked_cred,
  e.mitre, e.hunt_match, ${MIT_SQL} AS mitigated`;

export async function explore(env: Env, zoneId: string, o: ExploreOpts) {
  const db = env.DB;
  const w = buildWhere(zoneId, o.hours, o.q);
  const sortSql = BY_NAME.get(o.sort)!.sql; // do catálogo
  const bucketLen = o.hours <= 72 ? 13 : 10;

  if (o.by) {
    // Resumir por: contagem, IPs distintos, mitigados e passes com origem 2xx.
    if (o.by === "mitre") {
      const r = await db.prepare(
        `SELECT e.mitre AS v, COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT_SQL}) AS mitigated,
                SUM(${ORIGIN_SQL}) AS origin_2xx FROM security_events e WHERE ${w.sql} AND e.mitre IS NOT NULL
         GROUP BY e.mitre LIMIT 500`).bind(...w.args).all<any>();
      const agg = new Map<string, { value: string; events: number; ips: number; mitigated: number; origin_2xx: number }>();
      for (const row of r.results) for (const t of String(row.v).split(",").filter(Boolean)) {
        const a = agg.get(t) || { value: t, events: 0, ips: 0, mitigated: 0, origin_2xx: 0 };
        a.events += row.events; a.ips = Math.max(a.ips, row.ips); a.mitigated += row.mitigated; a.origin_2xx += row.origin_2xx;
        agg.set(t, a);
      }
      return { by: o.by, query: w.query, groups: [...agg.values()].sort((a, b) => b.events - a.events).slice(0, 100) };
    }
    const col = BY_NAME.get(o.by)!.sql;
    const r = await db.prepare(
      `SELECT ${col} AS value, COUNT(*) AS events, COUNT(DISTINCT e.client_ip) AS ips, SUM(${MIT_SQL}) AS mitigated,
              SUM(${ORIGIN_SQL}) AS origin_2xx, MAX(e.datetime) AS last
         FROM security_events e WHERE ${w.sql} GROUP BY ${col} ORDER BY events DESC LIMIT 100`).bind(...w.args).all();
    return { by: o.by, query: w.query, groups: r.results };
  }

  const [rows, count, hist] = await db.batch([
    db.prepare(`SELECT ${COLUMNS} FROM security_events e WHERE ${w.sql}
                ORDER BY ${sortSql} ${o.dir}, e.datetime DESC LIMIT ${o.limit} OFFSET ${o.offset}`).bind(...w.args),
    db.prepare(`SELECT COUNT(*) AS n FROM security_events e WHERE ${w.sql}`).bind(...w.args),
    db.prepare(`SELECT substr(e.datetime, 1, ${bucketLen}) AS bucket, e.action AS action, COUNT(*) AS n
                FROM security_events e WHERE ${w.sql} GROUP BY 1, 2 ORDER BY 1`).bind(...w.args),
  ]);
  return {
    query: w.query, total: (count.results[0] as any)?.n ?? 0, rows: rows.results, bucket: bucketLen === 13 ? "hour" : "day",
    timeline: hist.results,
  };
}

/** Exportação CSV do resultado (até 50 mil linhas), com proteção contra CSV injection. */
export async function exploreCsv(env: Env, zoneId: string, o: ExploreOpts): Promise<string> {
  const w = buildWhere(zoneId, o.hours, o.q);
  const r = await env.DB.prepare(`SELECT ${COLUMNS} FROM security_events e WHERE ${w.sql} ORDER BY e.datetime DESC LIMIT 50000`)
    .bind(...w.args).all<Record<string, unknown>>();
  const cols = ["datetime", "ray_name", "action", "source", "rule_id", "description", "client_ip", "client_asn", "client_asn_desc",
    "country", "host", "method", "path", "query", "user_agent", "edge_status", "origin_status", "attack_score", "sqli_score",
    "xss_score", "rce_score", "bot_score", "ja4", "ip_class", "leaked_cred", "mitre", "hunt_match", "mitigated"];
  const esc = (v: unknown) => {
    let s = v == null ? "" : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  };
  return [cols.join(","), ...r.results.map((row) => cols.map((c) => esc(row[c])).join(","))].join("\n");
}

// ---------------------------------------------------------------- consultas salvas

export async function listSaved(env: Env, zoneId: string): Promise<SavedQuery[]> {
  const rows = await env.DB.prepare(
    "SELECT id, name, query, created_by, created_at FROM saved_queries WHERE zone_id IS NULL OR zone_id = ? ORDER BY name LIMIT 100",
  ).bind(zoneId).all<{ id: number; name: string; query: string; created_by: string }>().catch(() => ({ results: [] as any[] }));
  return [
    ...BUILTIN_QUERIES.map((b) => ({ ...b, builtin: true })),
    ...rows.results.map((r: any) => ({ id: `u-${r.id}`, name: r.name, description: tr("Salva por {0}", [r.created_by]), query: r.query, builtin: false })),
  ];
}

export async function saveQuery(env: Env, zoneId: string, who: string, body: any): Promise<SavedQuery> {
  const name = String(body?.name ?? "").trim();
  const query = String(body?.query ?? "").trim();
  if (!name || name.length > 60 || /[\u0000-\u001f<>]/.test(name)) throw new QueryError(tr("Nome inválido (até 60 caracteres, sem < ou >)."));
  if (!query) throw new QueryError(tr("A consulta está vazia."));
  buildWhere(zoneId, 1, query); // valida: lança QueryError se não passar no parser
  const n = (await env.DB.prepare("SELECT COUNT(*) AS n FROM saved_queries WHERE zone_id = ?").bind(zoneId).first<{ n: number }>())?.n ?? 0;
  if (n >= 50) throw new QueryError(tr("Limite de 50 consultas salvas por zona."));
  const at = new Date().toISOString();
  const r = await env.DB.prepare("INSERT INTO saved_queries (zone_id, name, query, created_by, created_at) VALUES (?,?,?,?,?)")
    .bind(zoneId, name, query, who, at).run();
  return { id: `u-${r.meta.last_row_id}`, name, description: tr("Salva por {0}", [who]), query, builtin: false };
}

export async function deleteSaved(env: Env, zoneId: string, id: string): Promise<boolean> {
  const m = /^u-(\d{1,12})$/.exec(id);
  if (!m) return false;
  const r = await env.DB.prepare("DELETE FROM saved_queries WHERE id = ? AND zone_id = ?").bind(Number(m[1]), zoneId).run();
  return (r.meta.changes ?? 0) > 0;
}

export function schemaInfo() {
  return {
    fields: FIELDS.map((f) => ({ name: f.name, kind: f.kind, label: f.label, group: !!f.group, show: !!f.show, ops: OPERATORS[f.kind] })),
    flags: [...FLAG_BY_NAME.keys()],
    limits: { query: MAX_QUERY_LEN, conditions: MAX_CONDITIONS, inValues: MAX_IN_VALUES },
  };
}
