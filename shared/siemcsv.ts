// Importação de logs da Cloudflare exportados em CSV do SIEM (Microsoft Sentinel, tabela Cloudflare_CL do conector legado).
// Roda no navegador (pré-visualização) e no Worker (gravação): o mesmo mapeamento nos dois lados.

/** Colunas que o painel usa. Só elas viajam do navegador para o Worker (o CSV do Sentinel tem mais de 100 colunas). */
export const NEEDED_COLUMNS = [
  "RayID_s", "EdgeStartTimestamp_t", "TimeGenerated", "ZoneName_s",
  "ClientIP_s", "ClientASN_d", "ClientCountry_s", "ClientIPClass_s",
  "ClientRequestHost_s", "ClientRequestMethod_s", "ClientRequestPath_s", "ClientRequestURI_s", "ClientRequestUserAgent_s",
  "EdgeResponseStatus_d", "OriginResponseStatus_d",
  "SecurityAction_s", "SecurityActions_s", "SecurityRuleID_s", "SecurityRuleID_g", "SecurityRuleIDs_s", "SecurityRuleDescription_s", "SecuritySources_s",
  "WAFAttackScore_d", "WAFSQLiAttackScore_d", "WAFXSSAttackScore_d", "WAFRCEAttackScore_d", "BotScore_d",
  "JA4_s", "LeakedCredentialCheckResult_s",
] as const;

export type Rec = Record<string, string>;

export interface MappedEvent {
  zoneName: string | null;
  datetime: string;          // ISO UTC sem milissegundos, como a API da Cloudflare entrega
  rayName: string;
  action: string | null;
  source: string | null;
  ruleId: string;
  description: string | null;
  clientIP: string;
  clientAsn: string | null;
  country: string | null;
  host: string;
  method: string | null;
  path: string | null;
  query: string | null;
  userAgent: string | null;
  edgeStatus: number | null;
  originStatus: number | null;
  attack: number | null; sqli: number | null; xss: number | null; rce: number | null; bot: number | null;
  ja4: string | null; ipClass: string | null; leaked: string | null;
}

export interface MapOpts {
  /** Fuso em que o SIEM mostrou as datas, em minutos em relação ao UTC (Brasil, sem horário de verão: -180). */
  tzOffsetMin: number;
  /** Importar também requisições sem ação de segurança (sem regra do WAF). Por padrão, não. */
  includeNoAction: boolean;
  /** Nome da zona para linhas sem ZoneName_s. */
  fallbackZone?: string | null;
}

// ---------------------------------------------------------------- CSV (RFC 4180)

/** Lê o CSV inteiro: aspas, vírgulas e quebras de linha dentro de campos, "" como aspas, BOM e CRLF. */
export function parseCsv(text: string): string[][] {
  const out: string[][] = [];
  let row: string[] = [], field = "", quoted = false, i = 0;
  if (text.charCodeAt(0) === 0xfeff) i = 1;
  for (; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false; }
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.length > 1 || row[0] !== "") out.push(row);
      row = [];
    } else field += c;
  }
  if (field !== "" || row.length) { row.push(field); if (row.length > 1 || row[0] !== "") out.push(row); }
  return out;
}

/** Linhas viram registros com só as colunas necessárias. */
export function toRecords(rows: string[][]): { headers: string[]; records: Rec[]; missing: string[]; format: "sentinel-cloudflare" | "desconhecido" } {
  const headers = (rows[0] ?? []).map((h) => h.trim());
  const idx = new Map<string, number>();
  headers.forEach((h, i) => { if (!idx.has(h)) idx.set(h, i); });
  const need = ["RayID_s", "ClientIP_s", "ClientRequestHost_s"];
  const missing = need.filter((h) => !idx.has(h));
  if (!idx.has("EdgeStartTimestamp_t") && !idx.has("TimeGenerated")) missing.push("EdgeStartTimestamp_t");
  const cols = NEEDED_COLUMNS.filter((c) => idx.has(c));
  const records: Rec[] = [];
  for (let r = 1; r < rows.length; r++) {
    const rec: Rec = {};
    for (const c of cols) rec[c] = (rows[r][idx.get(c)!] ?? "").trim();
    records.push(rec);
  }
  return { headers, records, missing, format: missing.length ? "desconhecido" : "sentinel-cloudflare" };
}

// ---------------------------------------------------------------- datas

const MONTHS: Record<string, number> = { jan: 0, fev: 1, mar: 2, abr: 3, mai: 4, jun: 5, jul: 6, ago: 7, set: 8, out: 9, nov: 10, dez: 11 };
const MONTHS_EN: Record<string, number> = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

/** Aceita ISO 8601, "30 de nov de 2026 09:47:33" (pt-BR) e "11/30/2026, 9:47:33 AM". Retorna ISO UTC ou null. */
export function parseTime(raw: string, tzOffsetMin: number): string | null {
  const s = raw.trim();
  if (!s) return null;
  let m = s.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s*(Z|[+-]\d{2}:?\d{2})?$/i);
  if (m) {
    const base = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    if (m[7]) {
      if (m[7].toUpperCase() === "Z") return iso(base);
      const sign = m[7][0] === "-" ? -1 : 1, d = m[7].replace(/[+-:]/g, "");
      return iso(base - sign * (+d.slice(0, 2) * 60 + +d.slice(2, 4)) * 60000);
    }
    return iso(base - tzOffsetMin * 60000);
  }
  m = s.match(/^(\d{1,2}) de ([a-zçã]{3,})\.? de (\d{4})[ ,]+(\d{1,2}):(\d{2}):(\d{2})/i);
  if (m) {
    const mo = MONTHS[m[2].toLowerCase().slice(0, 3)];
    if (mo === undefined) return null;
    return iso(Date.UTC(+m[3], mo, +m[1], +m[4], +m[5], +m[6]) - tzOffsetMin * 60000);
  }
  m = s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4}),?\s+(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?\s*(AM|PM)?$/i);
  if (m) {
    let h = +m[4];
    if (m[7]) { h = h % 12; if (m[7].toUpperCase() === "PM") h += 12; }
    return iso(Date.UTC(+m[3], +m[1] - 1, +m[2], h, +m[5], +m[6]) - tzOffsetMin * 60000);
  }
  m = s.match(/^([A-Za-z]{3})[a-z]*\.? (\d{1,2}),? (\d{4}),? (\d{1,2}):(\d{2}):(\d{2})\s*(AM|PM)?$/i);
  if (m) {
    const mo = MONTHS_EN[m[1].toLowerCase()];
    if (mo === undefined) return null;
    let h = +m[4];
    if (m[7]) { h = h % 12; if (m[7].toUpperCase() === "PM") h += 12; }
    return iso(Date.UTC(+m[3], mo, +m[2], h, +m[5], +m[6]) - tzOffsetMin * 60000);
  }
  return null;
}

// ---------------------------------------------------------------- campos

const num = (v: string | undefined): number | null => {
  if (v == null || v === "") return null;
  const n = Number(v.replace(/^'/, ""));
  return Number.isFinite(n) ? n : null;
};
const int = (v: string | undefined) => { const n = num(v); return n == null ? null : Math.round(n); };
/** Pontuação 1–99 do WAF/bot; 0 significa "não calculada". */
const score = (v: string | undefined) => { const n = int(v); return n != null && n >= 1 && n <= 99 ? n : null; };
const cap = (v: string | undefined, n: number) => { const s = (v ?? "").replace(/[\u0000-\u001f\u007f]/g, " ").trim(); return s ? s.slice(0, n) : null; };

function firstOf(v: string | undefined): string | null {
  if (!v) return null;
  const t = v.trim();
  if (t.startsWith("[")) {
    try { const a = JSON.parse(t); const x = Array.isArray(a) ? a.find((y) => typeof y === "string" && y) : null; return x ? String(x) : null; } catch { return null; }
  }
  return t || null;
}

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:.]+$/i;
const validIp = (s: string) => (IPV4.test(s) && s.split(".").every((o) => +o <= 255)) || (s.includes(":") && IPV6.test(s) && s.length <= 45);
const HOST = /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/i;

/** Palavras que marcam um parâmetro como sensível (senha, token, código OAuth, e-mail…). O valor vira "***". */
const SECRET_WORDS = new Set([
  "pass", "password", "passwd", "pwd", "senha", "secret", "segredo", "token", "key", "apikey", "auth", "authorization", "session", "sess", "sid",
  "jwt", "cookie", "csrf", "xsrf", "signature", "sig", "cpf", "cnpj", "email", "mail", "phone", "fone", "code", "state", "otp", "cvv", "card", "cartao",
]);
const words = (k: string) => k.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);

/** Esconde o valor de parâmetros sensíveis da query; o resto (payloads de ataque inclusive) fica como veio. */
export function redactQuery(q: string): string {
  return q.replace(/^\?/, "").split("&").map((kv) => {
    const i = kv.indexOf("=");
    if (i < 0) return kv;
    let k = kv.slice(0, i);
    try { k = decodeURIComponent(k); } catch { /* chave crua */ }
    const val = kv.slice(i + 1);
    let dec = val;
    try { dec = decodeURIComponent(val); } catch { /* valor cru */ }
    const secretKey = words(k).some((w) => SECRET_WORDS.has(w));
    const secretVal = /^[^\s@]+@[^\s@]+\.[a-z]{2,}$/i.test(dec) || /^[A-Za-z0-9_+/=.-]{40,}$/.test(dec);
    return secretKey || secretVal ? `${kv.slice(0, i)}=***` : kv;
  }).join("&");
}

// ---------------------------------------------------------------- mapeamento de uma linha

export type MapResult = { ok: true; ev: MappedEvent } | { ok: false; reason: string };

export function mapRow(r: Rec, o: MapOpts): MapResult {
  const ray = cap(r.RayID_s, 64);
  if (!ray) return { ok: false, reason: "sem RayID" };
  const dt = parseTime(r.EdgeStartTimestamp_t || r.TimeGenerated || "", o.tzOffsetMin);
  if (!dt) return { ok: false, reason: "data não reconhecida" };
  const ip = (r.ClientIP_s || "").trim();
  if (!validIp(ip)) return { ok: false, reason: "IP inválido" };
  const host = (r.ClientRequestHost_s || "").trim().toLowerCase();
  if (!host || !HOST.test(host) || host.length > 253) return { ok: false, reason: "host inválido" };

  const action = (r.SecurityAction_s || firstOf(r.SecurityActions_s) || "").toLowerCase().replace(/[^a-z_]/g, "").slice(0, 40) || null;
  if (!action && !o.includeNoAction) return { ok: false, reason: "sem ação de segurança" };

  let ruleId = (r.SecurityRuleID_s || r.SecurityRuleID_g || firstOf(r.SecurityRuleIDs_s) || "").toLowerCase().replace(/-/g, "");
  if (!/^[a-f0-9]{8,64}$/.test(ruleId)) ruleId = "";
  const zone = (r.ZoneName_s || o.fallbackZone || "").trim().toLowerCase().replace(/\.$/, "");
  const uri = r.ClientRequestURI_s || "";
  const qi = uri.indexOf("?");
  const path = cap(r.ClientRequestPath_s || (qi >= 0 ? uri.slice(0, qi) : uri), 1024);
  const query = qi >= 0 ? `?${redactQuery(uri.slice(qi + 1))}`.slice(0, 2048) : null;
  const country = (r.ClientCountry_s || "").trim().toUpperCase();
  const asn = int(r.ClientASN_d);

  return {
    ok: true,
    ev: {
      zoneName: zone && HOST.test(zone) ? zone : null,
      datetime: dt, rayName: ray,
      action: action || "none",
      source: firstOf(r.SecuritySources_s)?.slice(0, 40) ?? null,
      ruleId,
      description: cap(r.SecurityRuleDescription_s, 300),
      clientIP: ip.toLowerCase(),
      clientAsn: asn != null && asn > 0 ? String(asn) : null,
      country: /^[A-Z]{2}$/.test(country) ? country : null,
      host,
      method: cap(r.ClientRequestMethod_s, 16)?.toUpperCase() ?? null,
      path, query,
      userAgent: cap(r.ClientRequestUserAgent_s, 512),
      edgeStatus: int(r.EdgeResponseStatus_d),
      originStatus: int(r.OriginResponseStatus_d),
      attack: score(r.WAFAttackScore_d), sqli: score(r.WAFSQLiAttackScore_d), xss: score(r.WAFXSSAttackScore_d), rce: score(r.WAFRCEAttackScore_d),
      bot: score(r.BotScore_d),
      ja4: cap(r.JA4_s, 64), ipClass: cap(r.ClientIPClass_s, 32), leaked: cap(r.LeakedCredentialCheckResult_s, 32),
    },
  };
}
