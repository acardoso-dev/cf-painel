// Internacionalização: português (padrão) e inglês, escolha do usuário.
//
// O texto em português é a própria chave: t("Salvar") devolve "Salvar" em pt e a tradução em en
// (dicionário em shared/en.ts). Texto sem tradução cai para a chave, então nada some da tela.
// Valores dinâmicos usam {0}, {1}…: t("{0} eventos", [n]).
// A troca de idioma recarrega a página, o que evita textos de módulos já avaliados no idioma antigo.
import { EN } from "../../shared/en";

export type Lang = "pt" | "en";
const KEY = "panel.lang";

function initial(): Lang {
  try {
    const v = localStorage.getItem(KEY);
    if (v === "pt" || v === "en") return v;
  } catch { /* ignore */ }
  return "pt"; // padrão do projeto
}

let lang: Lang = initial();
if (typeof document !== "undefined") document.documentElement.lang = lang === "en" ? "en" : "pt-BR";

export const getLang = (): Lang => lang;
export const locale = () => (lang === "en" ? "en-US" : "pt-BR");

export function setLang(next: Lang) {
  if (next === lang) return;
  try { localStorage.setItem(KEY, next); } catch { /* ignore */ }
  window.location.reload();
}

const fill = (s: string, args?: readonly (string | number | null | undefined)[]) =>
  args ? s.replace(/\{(\d+)\}/g, (m, i) => (args[Number(i)] === undefined || args[Number(i)] === null ? "" : String(args[Number(i)]))) : s;

/** Texto da interface (chave em português). */
export function tr(pt: string, args?: readonly (string | number | null | undefined)[]): string {
  const s = lang === "en" ? EN[pt] ?? pt : pt;
  return fill(s, args);
}

// Padrões para textos dinâmicos vindos do servidor: chaves do dicionário com {0}, {1}… viram regex.
let patterns: { re: RegExp; to: string }[] | null = null;
function compile() {
  patterns = [];
  for (const [k, v] of Object.entries(EN)) {
    if (!/\{\d+\}/.test(k)) continue;
    const esc = k.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace(/\{\d+\}/g, "(.+?)");
    patterns.push({ re: new RegExp(`^${esc}$`, "s"), to: v });
  }
  patterns.sort((a, b) => b.re.source.length - a.re.source.length);
}

/** Texto vindo da API/banco (mensagens de erro, achados, incidentes): exato, depois por padrão. */
export function tx(text: string | null | undefined): string {
  if (text === null || text === undefined || text === "") return text ?? "";
  if (lang !== "en") return text;
  const exact = EN[text];
  if (exact !== undefined) return exact;
  if (!patterns) compile();
  for (const p of patterns!) {
    const m = p.re.exec(text);
    if (m) return p.to.replace(/\{(\d+)\}/g, (_, i) => tx(m[Number(i) + 1] ?? ""));
  }
  return text;
}

/** Nome do país no idioma atual (Intl), com o código como alternativa. */
const dn: Record<string, Intl.DisplayNames | null> = {};
export function countryName(code: string, fallback?: string): string {
  const k = locale();
  if (dn[k] === undefined) { try { dn[k] = new Intl.DisplayNames([k], { type: "region" }); } catch { dn[k] = null; } }
  try { return dn[k]?.of(code.toUpperCase()) || fallback || code; } catch { return fallback || code; }
}
export const t = tr;
