// Máscara de dados sensíveis para tudo o que aparece no PDF: tokens, senhas, cookies, chaves e dados pessoais.
// Regra de ouro do relatório: nunca imprimir valor de parâmetro, cookie ou cabeçalho; só rotas normalizadas e chaves.

const SECRET_KEY =
  "pass(?:word|wd)?|pwd|senha|secret|segredo|token|api[_-]?key|apikey|auth(?:orization)?|session(?:id)?|sess|sid|jwt|cookie|set-cookie|" +
  "access[_-]?token|refresh[_-]?token|id[_-]?token|csrf|xsrf|signature|sig|key|cpf|cnpj|rg|email|e-mail|mail|phone|fone|tel|cel|card|cartao|cc|cvv|otp|code";

const RE_KV = new RegExp(`\\b(${SECRET_KEY})(\\s*[=:]\\s*)("[^"]*"|'[^']*'|[^&\\s;,]+)`, "gi");
const RE_BEARER = /\b(bearer|basic|digest)\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const RE_JWT = /\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*/g;
const RE_EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const RE_CNPJ = /\b\d{2}\.?\d{3}\.?\d{3}\/?\d{4}-?\d{2}\b/g;
const RE_CPF = /\b\d{3}\.?\d{3}\.?\d{3}-?\d{2}\b/g;
const RE_CARD = /\b(?:\d[ -]?){13,19}\b/g;
const RE_UUID = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const RE_LONGTOKEN = /\b[A-Za-z0-9_+/=-]{32,}\b/g;

/** Mascara qualquer texto livre (padrão detectado, descrição de regra, user-agent…). */
export function maskText(input: unknown, max = 160): string {
  let s = String(input ?? "");
  s = s.replace(RE_JWT, "{jwt}")
    .replace(RE_BEARER, "$1 ***")
    .replace(RE_KV, "$1$2***")
    .replace(RE_EMAIL, "***@***")
    .replace(RE_CNPJ, "{cnpj}")
    .replace(RE_CPF, "{cpf}")
    .replace(RE_CARD, "{cartao}")
    .replace(RE_UUID, "{uuid}")
    .replace(RE_LONGTOKEN, "{token}");
  s = s.replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim();
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Normaliza o caminho: ids numéricos, uuids, hashes, tokens e e-mails viram marcadores (agrupa rotas e esconde dados). */
export function normPath(path: unknown, max = 90): string {
  let p = String(path ?? "");
  try { p = decodeURIComponent(p); } catch { /* mantém cru */ }
  p = p.split("?")[0];
  const segs = p.split("/").map((seg) => {
    if (!seg) return seg;
    if (RE_EMAIL.test(seg)) { RE_EMAIL.lastIndex = 0; return "{email}"; }
    RE_EMAIL.lastIndex = 0;
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)) return "{uuid}";
    if (/^\d{4,}$/.test(seg)) return "{id}";
    if (/^[0-9a-f]{16,}$/i.test(seg)) return "{hash}";
    if (/^[A-Za-z0-9_+=-]{24,}$/.test(seg)) return "{token}";
    if (/^\d{3}\.?\d{3}\.?\d{3}-?\d{2}$/.test(seg) || /^\d{11,14}$/.test(seg)) return "{doc}";
    return seg;
  });
  const out = maskText(segs.join("/"), 400).replace(/\s/g, "");
  return out.length > max ? `${out.slice(0, max - 1)}…` : out || "/";
}

/** Só os nomes dos parâmetros: "?id=***&q=***". Nunca os valores. */
export function safeQuery(query: unknown, max = 70): string {
  const q = String(query ?? "").replace(/^\?/, "");
  if (!q) return "";
  const keys: string[] = [];
  for (const pair of q.split("&")) {
    const k = pair.split("=")[0].trim();
    if (!k) continue;
    const key = maskText(k.length > 24 ? `${k.slice(0, 23)}…` : k, 26).replace(/[^\w.\-[\]{}*@…]/g, "");
    if (key && !keys.includes(key)) keys.push(key);
    if (keys.length >= 6) break;
  }
  const s = `?${keys.map((k) => `${k}=***`).join("&")}`;
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

/** Host/regra/descrição que podem vir de dados externos: tira controles e limita. */
export const cleanLabel = (v: unknown, max = 80) => maskText(v, max);
