// Utilidades pequenas usadas no Worker e no navegador. Um só lugar para cada uma, com testes.

/** Máximo de incidentes numa ação em lote. A tela bloqueia a seleção além disso; o Worker recusa. */
export const INCIDENT_BULK_MAX = 100;

/** Lê um inteiro de um parâmetro de URL, limitado a [min, max]; vazio ou inválido volta o padrão. */
export const clampInt = (v: string | null, def: number, min: number, max: number): number => {
  const n = Number(v);
  return Number.isFinite(n) && v !== null && v !== "" ? Math.min(Math.max(Math.floor(n), min), max) : def;
};

/** Escapa texto para HTML, inclusive aspas (seguro também dentro de atributos). */
export const htmlEscape = (s: string): string =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]!));

/** Campo CSV entre aspas, com proteção contra CSV injection (fórmulas no Excel). */
export const csvEscape = (v: unknown): string => {
  let s = v == null ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return `"${s.replace(/"/g, '""')}"`;
};

export const toCsv = (cols: readonly string[], rows: Record<string, unknown>[]): string =>
  [cols.join(","), ...rows.map((r) => cols.map((c) => csvEscape(r[c])).join(","))].join("\n");
