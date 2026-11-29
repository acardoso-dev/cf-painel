// Idioma das respostas do servidor: português (padrão) ou inglês, escolhido pelo usuário.
// O cabeçalho X-Lang vem da interface; em tarefas agendadas (alertas) vale o idioma configurado.
// O texto em português é a chave (dicionário em shared/en.ts); sem tradução, cai para o português.
import { AsyncLocalStorage } from "node:async_hooks";
import { EN } from "../shared/en";

export type Lang = "pt" | "en";
const store = new AsyncLocalStorage<Lang>();

export const getLang = (): Lang => store.getStore() ?? "pt";
export const runWithLang = <T>(lang: Lang, fn: () => T): T => store.run(lang, fn);
export const parseLang = (v: string | null | undefined): Lang => (String(v || "").toLowerCase().startsWith("en") ? "en" : "pt");

type Arg = string | number | null | undefined;
const fill = (s: string, args?: readonly Arg[]) =>
  args ? s.replace(/\{(\d+)\}/g, (_m, i) => (args[Number(i)] === undefined || args[Number(i)] === null ? "" : String(args[Number(i)]))) : s;

export function tr(pt: string, args?: readonly Arg[]): string {
  const s = getLang() === "en" ? EN[pt] ?? pt : pt;
  return fill(s, args);
}

/** Traduz um texto já montado (exato ou por padrão com {n}); usado para catálogos criados na carga do módulo. */
let patterns: { re: RegExp; to: string }[] | null = null;
export function tx(text: string | null | undefined): string {
  if (text === null || text === undefined || text === "") return text ?? "";
  if (getLang() !== "en") return text;
  const exact = EN[text];
  if (exact !== undefined) return exact;
  if (!patterns) {
    patterns = [];
    for (const [k, v] of Object.entries(EN)) {
      if (!/\{\d+\}/.test(k)) continue;
      patterns.push({ re: new RegExp(`^${k.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{\d+\}/g, "(.+?)")}$`, "s"), to: v });
    }
    patterns.sort((a, b) => b.re.source.length - a.re.source.length);
  }
  for (const p of patterns) {
    const m = p.re.exec(text);
    if (m) return p.to.replace(/\{(\d+)\}/g, (_x, i) => tx(m[Number(i) + 1] ?? ""));
  }
  return text;
}

// Campos da API que carregam texto para leitura humana. Só estes são traduzidos na resposta: valores de
// dados (severidade, status, nomes de zona, user-agents…) nunca passam por aqui.
const TEXT_KEYS = new Set([
  "error", "message", "reason", "title", "detail", "fix", "label", "help", "description", "hint", "summary", "note",
  "detect", "feature", "why", "text", "name", "recommendation", "impact", "requires", "skipped", "notes", "action_text", "status_text",
]);
const memo = new Map<string, string>();
function txMemo(s: string): string {
  const hit = memo.get(s);
  if (hit !== undefined) return hit;
  const out = tx(s);
  if (memo.size > 4000) memo.clear();
  memo.set(s, out);
  return out;
}
function walk(v: unknown, textual: boolean): unknown {
  if (typeof v === "string") return textual && v.length < 1200 ? txMemo(v) : v;
  if (Array.isArray(v)) return v.map((x) => walk(x, textual));
  if (v && typeof v === "object") {
    const o = v as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(o)) out[k] = walk(o[k], TEXT_KEYS.has(k));
    return out;
  }
  return v;
}
/** Em inglês, traduz os campos de texto de uma resposta JSON (catálogos, achados, mensagens vindas do banco). */
export async function localize(res: Response): Promise<Response> {
  if (getLang() !== "en" || !(res.headers.get("Content-Type") || "").includes("application/json")) return res;
  try {
    const body = walk(await res.clone().json(), false);
    const headers = new Headers(res.headers);
    return new Response(JSON.stringify(body), { status: res.status, statusText: res.statusText, headers });
  } catch { return res; }
}
