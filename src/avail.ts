// Recursos que dependem de plano, de token ou de binding: quando faltam, a API devolve um aviso
// padronizado em vez de erro, e a interface mostra "Recurso ausente devido ao plano".

import { tr } from "./i18n";

export type Unavailable = { available: false; reason: "plan" | "config"; message: string; hint?: string };

export const unavailable = (reason: "plan" | "config", message: string, hint?: string): Unavailable =>
  ({ available: false, reason, message, hint });

/** Erros HTTP 401/403/404 da API da Cloudflare em recursos opcionais costumam indicar plano ou permissão ausente. */
export function planError(e: unknown, feature: string): Unavailable | null {
  const s = (e as { status?: number })?.status;
  const m = String((e as Error)?.message || "");
  if (s === 403 || s === 401 || s === 404 || /not entitled|not available|upgrade|permission|authentication/i.test(m)) {
    return unavailable("plan", tr("Recurso ausente devido ao plano: {0}.", [feature]),
      tr("A conta, o plano ou o token não dá acesso a este recurso da Cloudflare."));
  }
  return null;
}
