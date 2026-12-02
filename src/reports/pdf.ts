// Renderizador PDF (pdf-lib, JavaScript puro: roda no Worker sem navegador). Lê só o ReportModel.
// Layout fixo: Resumo Executivo → quebra de página obrigatória → Assuntos Técnicos. Cabeçalho, rodapé e "Página X de Y" em todas as páginas.

import { PDFDocument, StandardFonts, rgb, type PDFFont, type PDFImage, type PDFPage, type RGB } from "pdf-lib";
import fontkit from "@pdf-lib/fontkit";
import type { PdfBrand } from "../branding";
import { tr } from "../i18n";
import { effLabel, expLabel, sevLabel } from "./analyze";
import { maskText } from "./mask";
import type { Delta, Finding, ReportModel } from "./types";

const W = 595.28, H = 841.89, M = 40, CW = W - 2 * M;
const TOP = H - 50, BOTTOM = 50;

export const hex = (h: string): RGB => rgb(parseInt(h.slice(1, 3), 16) / 255, parseInt(h.slice(3, 5), 16) / 255, parseInt(h.slice(5, 7), 16) / 255);
export const C = {
  ink: hex("#1f2933"), muted: hex("#66707a"), line: hex("#d9dee3"), zebra: hex("#f5f7f9"), head: hex("#e8edf2"), white: hex("#ffffff"),
  navy: hex("#0b1f33"), brand: hex("#f6821f"), green: hex("#1f9d55"), red: hex("#d64545"), amber: hex("#d9822b"), blue: hex("#2f6fdc"), gray: hex("#aab4be"),
  darkred: hex("#8e1b1b"),
};
const SEV_COLOR: Record<number, RGB> = { 4: C.darkred, 3: C.red, 2: C.amber, 1: hex("#6b7c8f") };
const PRIO_COLOR: Record<string, RGB> = { P1: C.darkred, P2: C.red, P3: C.amber, P4: hex("#6b7c8f") };

// ---------------------------------------------------------------- texto seguro para a fonte padrão (WinAnsi)

const FALLBACK: Record<string, string> = { "→": "->", "←": "<-", "≥": ">=", "≤": "<=", "▲": "+", "▼": "-", "✓": "ok", "✗": "x", "−": "-", "·": "·", " ": " " };
const OK_SPECIAL = new Set("€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ");
export function san(input: unknown): string {
  let out = "";
  for (const ch of String(input ?? "")) {
    const c = ch.codePointAt(0)!;
    if ((c >= 0x20 && c <= 0x7e) || (c >= 0xa1 && c <= 0xff) || OK_SPECIAL.has(ch)) out += ch;
    else if (FALLBACK[ch] !== undefined) out += FALLBACK[ch];
    else if (c === 0x0a || c === 0x09 || c === 0xa0) out += " ";
    else out += "?";
  }
  return out;
}

type Cell = string | { t: string; color?: RGB; bold?: boolean };
interface Col { h: string; w: number; align?: "l" | "r" | "c" }

class Doc {
  pdf!: PDFDocument;
  reg!: PDFFont;
  bold!: PDFFont;
  pages: PDFPage[] = [];
  page!: PDFPage;
  y = TOP;
  numLocale: string;
  logo: PDFImage | null = null;
  constructor(private m: ReportModel, private brand: PdfBrand | null = null) { this.numLocale = m.meta.lang === "en" ? "en-US" : "pt-BR"; }

  async init() {
    this.pdf = await PDFDocument.create();
    // Fonte do Google Fonts (baixada e guardada em cache pelo branding); qualquer falha cai na Helvetica.
    try {
      if (this.brand?.font) {
        this.pdf.registerFontkit(fontkit);
        this.reg = await this.pdf.embedFont(this.brand.font.regular, { subset: true });
        this.bold = await this.pdf.embedFont(this.brand.font.bold, { subset: true });
      }
    } catch (e) { console.error("fonte do PDF (usando Helvetica):", (e as Error).message); }
    if (!this.reg || !this.bold) {
      this.reg = await this.pdf.embedFont(StandardFonts.Helvetica);
      this.bold = await this.pdf.embedFont(StandardFonts.HelveticaBold);
    }
    try {
      if (this.brand?.logo) this.logo = this.brand.logo.mime === "image/png" ? await this.pdf.embedPng(this.brand.logo.bytes) : await this.pdf.embedJpg(this.brand.logo.bytes);
    } catch (e) { console.error("logo do PDF (ignorada):", (e as Error).message); }
    this.pdf.setTitle(san(this.m.meta.title));
    this.pdf.setAuthor("Painel WAF");
    this.pdf.setSubject(san(`${this.m.meta.scope} — ${this.m.meta.periodLabel}`));
    this.pdf.setCreator("Painel WAF");
    this.pdf.setProducer("Painel WAF (pdf-lib)");
    this.pdf.setCreationDate(new Date(this.m.meta.generatedAt));
    this.pdf.setModificationDate(new Date(this.m.meta.generatedAt));
  }

  n = (v: number) => Math.round(v).toLocaleString(this.numLocale);
  pct = (v: number | null, d = 1) => (v === null ? "—" : `${v.toLocaleString(this.numLocale, { minimumFractionDigits: 0, maximumFractionDigits: d })}%`);

  // ---- páginas
  newPage() {
    this.page = this.pdf.addPage([W, H]);
    this.pages.push(this.page);
    this.y = TOP;
    if (this.pages.length > 1) {
      this.text(this.m.meta.title, M, H - 30, 8, this.bold, C.muted);
      this.textRight(`${this.m.meta.scope} · ${this.m.meta.periodLabel}`, W - M, H - 30, 7.5, this.reg, C.muted, 330);
      this.page.drawLine({ start: { x: M, y: H - 36 }, end: { x: W - M, y: H - 36 }, thickness: 0.6, color: C.line });
    }
  }
  ensure(h: number) { if (this.y - h < BOTTOM) this.newPage(); }

  // ---- texto
  width(s: string, size: number, font: PDFFont) { return font.widthOfTextAtSize(san(s), size); }
  text(s: string, x: number, y: number, size: number, font: PDFFont, color: RGB) {
    const t = san(s);
    if (t) this.page.drawText(t, { x, y, size, font, color });
  }
  textRight(s: string, xr: number, y: number, size: number, font: PDFFont, color: RGB, maxW?: number) {
    let t = san(s);
    if (maxW) t = this.fit(t, size, font, maxW);
    this.text(t, xr - font.widthOfTextAtSize(t, size), y, size, font, color);
  }
  fit(s: string, size: number, font: PDFFont, maxW: number) {
    let t = san(s);
    if (font.widthOfTextAtSize(t, size) <= maxW) return t;
    while (t.length > 1 && font.widthOfTextAtSize(`${t}...`, size) > maxW) t = t.slice(0, -1);
    return `${t}...`;
  }
  wrap(s: string, size: number, font: PDFFont, maxW: number, maxLines = 99): string[] {
    const words = san(s).split(/\s+/).filter(Boolean);
    const lines: string[] = [];
    let cur = "";
    const push = () => { if (cur) { lines.push(cur); cur = ""; } };
    for (let w of words) {
      while (font.widthOfTextAtSize(w, size) > maxW) { // palavra maior que a coluna (caminhos longos): quebra por caractere
        let i = w.length;
        while (i > 1 && font.widthOfTextAtSize(w.slice(0, i), size) > maxW) i--;
        push();
        lines.push(w.slice(0, i));
        w = w.slice(i);
      }
      const test = cur ? `${cur} ${w}` : w;
      if (font.widthOfTextAtSize(test, size) <= maxW) cur = test;
      else { push(); cur = w; }
    }
    push();
    if (lines.length > maxLines) {
      const keep = lines.slice(0, maxLines);
      keep[maxLines - 1] = this.fit(`${keep[maxLines - 1]}...`, size, font, maxW);
      return keep;
    }
    return lines.length ? lines : [""];
  }
  para(s: string, o: { size?: number; font?: PDFFont; color?: RGB; x?: number; w?: number; gap?: number; lead?: number } = {}) {
    const size = o.size ?? 9, font = o.font ?? this.reg, w = o.w ?? CW, x = o.x ?? M, lead = o.lead ?? size * 1.35;
    const lines = this.wrap(s, size, font, w);
    for (const l of lines) {
      this.ensure(lead);
      this.text(l, x, this.y - size, size, font, o.color ?? C.ink);
      this.y -= lead;
    }
    this.y -= o.gap ?? 3;
  }
  gap(n: number) { this.y -= n; }

  // ---- blocos
  section(num: string, title: string) {
    this.ensure(40);
    this.page.drawRectangle({ x: M, y: this.y - 20, width: 4, height: 20, color: C.brand });
    this.text(`${num}  ${title}`, M + 12, this.y - 15, 14, this.bold, C.navy);
    this.y -= 30;
  }
  h2(title: string) {
    this.ensure(36);
    this.y -= 4;
    this.text(title, M, this.y - 11, 10.5, this.bold, C.navy);
    this.page.drawLine({ start: { x: M, y: this.y - 16 }, end: { x: W - M, y: this.y - 16 }, thickness: 0.6, color: C.line });
    this.y -= 24;
  }
  pill(label: string, x: number, y: number, color: RGB, size = 7) {
    const t = san(label);
    const w = this.bold.widthOfTextAtSize(t, size) + 8;
    this.page.drawRectangle({ x, y: y - 2, width: w, height: size + 4, color, borderWidth: 0 });
    this.text(t, x + 4, y + 0.5, size, this.bold, C.white);
    return w;
  }

  deltaText(d: Delta, goodWhenUp: boolean | null): { t: string; color: RGB } {
    if (d.pct === null) return { t: tr("novo no período"), color: C.muted };
    if (d.pct === 0) return { t: tr("estável vs. período anterior"), color: C.muted };
    const up = d.pct > 0;
    const good = goodWhenUp === null ? null : up === goodWhenUp;
    const sign = up ? "+" : "";
    return { t: `${sign}${d.pct.toLocaleString(this.numLocale, { maximumFractionDigits: 1 })}% ${tr("vs. anterior")}`, color: good === null ? C.muted : good ? C.green : C.red };
  }
  kpi(x: number, y: number, w: number, h: number, label: string, d: Delta, goodWhenUp: boolean | null, accent: RGB) {
    this.page.drawRectangle({ x, y: y - h, width: w, height: h, color: C.white, borderColor: C.line, borderWidth: 0.8 });
    this.page.drawRectangle({ x, y: y - h, width: 3, height: h, color: accent });
    this.text(label, x + 10, y - 14, 7.8, this.reg, C.muted);
    this.text(this.n(d.cur), x + 10, y - 36, 19, this.bold, C.ink);
    const dt = this.deltaText(d, goodWhenUp);
    this.text(dt.t, x + 10, y - h + 8, 7.3, this.reg, dt.color);
  }

  table(cols: Col[], rows: Cell[][], o: { size?: number; x?: number; w?: number; maxLines?: number; empty?: string } = {}) {
    const size = o.size ?? 7.6, x0 = o.x ?? M, tw = o.w ?? CW, pad = 3.2, lead = size * 1.28;
    const totalW = cols.reduce((s, c) => s + c.w, 0);
    const widths = cols.map((c) => (c.w / totalW) * tw);
    const rowCells = (row: Cell[]) => row.map((c, i) => {
      const cell = typeof c === "string" ? { t: c } : c;
      const font = cell.bold ? this.bold : this.reg;
      return { ...cell, font, lines: this.wrap(cell.t, size, font, widths[i] - 2 * pad, o.maxLines ?? 4), align: cols[i].align };
    });
    const firstH = rows.length ? Math.max(...rowCells(rows[0]).map((c) => c.lines.length)) * lead + 2 * pad : 0;
    const header = () => {
      const hh = lead + 2 * pad + 1;
      this.ensure(hh + firstH);
      this.page.drawRectangle({ x: x0, y: this.y - hh, width: tw, height: hh, color: C.head });
      let x = x0;
      cols.forEach((c, i) => {
        const t = this.fit(c.h, size, this.bold, widths[i] - 2 * pad);
        const tx = c.align === "r" ? x + widths[i] - pad - this.bold.widthOfTextAtSize(t, size) : c.align === "c" ? x + (widths[i] - this.bold.widthOfTextAtSize(t, size)) / 2 : x + pad;
        this.text(t, tx, this.y - pad - size + 0.5, size, this.bold, C.navy);
        x += widths[i];
      });
      this.y -= hh;
    };
    if (!rows.length) { this.para(o.empty ?? tr("Sem dados no período."), { size: 8.5, color: C.muted, x: x0, w: tw }); return; }
    header();
    rows.forEach((row, ri) => {
      const cells = rowCells(row);
      const rh = Math.max(...cells.map((c) => c.lines.length)) * lead + 2 * pad;
      if (this.y - rh < BOTTOM) { this.newPage(); header(); }
      if (ri % 2 === 1) this.page.drawRectangle({ x: x0, y: this.y - rh, width: tw, height: rh, color: C.zebra });
      let x = x0;
      cells.forEach((c, i) => {
        c.lines.forEach((l, li) => {
          const lw = c.font.widthOfTextAtSize(l, size);
          const tx = c.align === "r" ? x + widths[i] - pad - lw : c.align === "c" ? x + (widths[i] - lw) / 2 : x + pad;
          this.text(l, tx, this.y - pad - size - li * lead + 0.5, size, c.font, c.color ?? C.ink);
        });
        x += widths[i];
      });
      this.page.drawLine({ start: { x: x0, y: this.y - rh }, end: { x: x0 + tw, y: this.y - rh }, thickness: 0.3, color: C.line });
      this.y -= rh;
    });
    this.y -= 6;
  }

  legend(items: [string, RGB][]) {
    this.ensure(14);
    let x = M;
    for (const [label, color] of items) {
      this.page.drawRectangle({ x, y: this.y - 8, width: 8, height: 8, color });
      this.text(label, x + 11, this.y - 7, 7.5, this.reg, C.muted);
      x += 11 + this.reg.widthOfTextAtSize(san(label), 7.5) + 14;
    }
    this.y -= 16;
  }
}

// ---------------------------------------------------------------- gráficos

function categoryBars(d: Doc, m: ReportModel) {
  const cats = m.tech.categories;
  if (!cats.length) { d.para(tr("Sem eventos no período."), { color: C.muted }); return; }
  d.legend([[tr("Mitigado"), C.green], [tr("Monitorado (Log)"), C.blue], [tr("Suspeito sem bloqueio"), C.red], [tr("Demais"), C.gray]]);
  const labelW = 175, numW = 120, barW = CW - labelW - numW - 8, max = Math.max(...cats.map((c) => c.events), 1);
  for (const c of cats) {
    d.ensure(18);
    const y = d.y;
    d.text(d.fit(c.label, 8, d.reg, labelW - 6), M, y - 11, 8, d.reg, C.ink);
    let x = M + labelW;
    const other = Math.max(0, c.events - c.mitigated - c.monitored - c.escaped);
    for (const [v, col] of [[c.mitigated, C.green], [c.monitored, C.blue], [c.escaped, C.red], [other, C.gray]] as [number, RGB][]) {
      const w = (v / max) * barW;
      if (w > 0.2) d.page.drawRectangle({ x, y: y - 14, width: w, height: 11, color: col });
      x += w;
    }
    d.textRight(`${d.n(c.events)} · ${d.n(c.escaped)} ${tr("s/ bloqueio")}`, W - M, y - 11, 7.6, d.reg, C.muted);
    d.y -= 18;
  }
  d.gap(4);
}

function dailyChart(d: Doc, m: ReportModel) {
  const days = m.tech.daily;
  const total = days.reduce((s, x) => s + x.mitigated + x.monitored + x.escaped + x.other, 0);
  if (!days.length || !total) { d.para(tr("Sem eventos no período."), { color: C.muted }); return; }
  d.legend([[tr("Mitigado"), C.green], [tr("Monitorado (Log)"), C.blue], [tr("Suspeito sem bloqueio"), C.red], [tr("Demais"), C.gray]]);
  const h = 105;
  d.ensure(h + 26);
  const x0 = M + 34, w = CW - 34, top = d.y;
  const max = Math.max(...days.map((x) => x.mitigated + x.monitored + x.escaped + x.other), 1);
  const nice = (() => { const p = 10 ** Math.floor(Math.log10(max)); const f = max / p; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p; })();
  for (let i = 0; i <= 4; i++) {
    const yy = top - h + (h * i) / 4;
    d.page.drawLine({ start: { x: x0, y: yy }, end: { x: x0 + w, y: yy }, thickness: 0.3, color: C.line });
    d.textRight(d.n((nice * i) / 4), x0 - 4, yy - 2.5, 6.5, d.reg, C.muted);
  }
  const slot = w / days.length, bw = Math.max(1.5, slot * 0.68), step = Math.ceil(days.length / 12);
  days.forEach((x, i) => {
    let yb = top - h;
    const bx = x0 + i * slot + (slot - bw) / 2;
    for (const [v, col] of [[x.mitigated, C.green], [x.monitored, C.blue], [x.escaped, C.red], [x.other, C.gray]] as [number, RGB][]) {
      const hh = (v / nice) * h;
      if (hh > 0.1) d.page.drawRectangle({ x: bx, y: yb, width: bw, height: hh, color: col });
      yb += hh;
    }
    if (i % step === 0) d.text(`${x.day.slice(8, 10)}/${x.day.slice(5, 7)}`, bx - 3, top - h - 10, 6.5, d.reg, C.muted);
  });
  d.y = top - h - 22;
}

// ---------------------------------------------------------------- seções

const firstSentence = (s: string, max = 150) => {
  const m = /^(.+?[.;])(\s|$)/.exec(s.trim());
  const t = (m ? m[1] : s).trim();
  if (t.length <= max) return t;
  const cut = t.slice(0, max - 1);
  return `${cut.slice(0, Math.max(40, cut.lastIndexOf(" ")))}…`;
};

function cover(d: Doc, m: ReportModel) {
  const p = d.page;
  p.drawRectangle({ x: 0, y: H - 104, width: W, height: 104, color: C.navy });
  p.drawRectangle({ x: 0, y: H - 108, width: W, height: 4, color: C.brand });
  d.text(m.meta.kind === "weekly" ? tr("RELATÓRIO SEMANAL").toUpperCase() : tr("RELATÓRIO MENSAL").toUpperCase(), M, H - 36, 9, d.bold, C.brand);
  d.text(m.meta.title, M, H - 60, 19, d.bold, C.white);
  d.text(d.fit(`${m.meta.scope} · ${m.meta.periodLabel}`, 9.5, d.reg, d.logo ? CW - 134 : CW), M, H - 78, 9.5, d.reg, hex("#cfd8e3"));
  const gen = tr("Gerado em {0}", [new Date(Date.parse(m.meta.generatedAt) + m.meta.utcOffsetHours * 3600_000).toISOString().slice(0, 16).replace("T", " ")]);
  d.text(`${gen} (UTC${m.meta.utcOffsetHours >= 0 ? "+" : "-"}${Math.abs(m.meta.utcOffsetHours)})  ·  ${tr("Período anterior: {0}", [m.meta.prevLabel])}`, M, H - 94, 7.5, d.reg, hex("#9fb0c3"));
  // Logo configurada no painel: caixa branca à direita, para valer com logos escuras ou claras.
  if (d.logo) {
    const bw = 118, bh = 64, bx = W - M - bw, by = H - 12 - bh - 8;
    p.drawRectangle({ x: bx, y: by, width: bw, height: bh, color: C.white, borderColor: C.line, borderWidth: 0.5 });
    const sc = Math.min((bw - 14) / d.logo.width, (bh - 14) / d.logo.height);
    p.drawImage(d.logo, { x: bx + (bw - d.logo.width * sc) / 2, y: by + (bh - d.logo.height * sc) / 2, width: d.logo.width * sc, height: d.logo.height * sc });
  }
  d.y = H - 126;
}


/** Primeira página: resumo em tom executivo (linguagem direta, sem termos técnicos). */
function summaryPage(d: Doc, m: ReportModel) {
  const s = m.summary;
  const tone = s.status === "ok" ? { c: C.green, bg: hex("#e8f6ee") } : s.status === "attention" ? { c: C.amber, bg: hex("#fdf1e3") } : { c: C.red, bg: hex("#fbe9e9") };
  // Situação geral
  const bh = 54, top = d.y;
  d.page.drawRectangle({ x: M, y: top - bh, width: CW, height: bh, color: tone.bg, borderColor: tone.c, borderWidth: 0.8 });
  d.page.drawCircle({ x: M + 28, y: top - bh / 2, size: 16, color: tone.c });
  d.text(s.status === "ok" ? "OK" : "!", M + (s.status === "ok" ? 21 : 25.5), top - bh / 2 - 4, s.status === "ok" ? 11 : 15, d.bold, C.white);
  d.text(s.headline, M + 54, top - 22, 13, d.bold, C.ink);
  d.wrap(s.subline, 8.6, d.reg, CW - 66, 2).forEach((ln, i) => d.text(ln, M + 54, top - 36 - i * 10.5, 8.6, d.reg, C.muted));
  d.y = top - bh - 12;

  // Quatro números
  const kw = (CW - 24) / 4, kh = 62, ky = d.y;
  const slaOk = s.response.mttaMin === null ? null : s.response.mttaMin <= s.response.slaMin;
  const at = d.deltaText(s.attempts, false);
  const cards: { label: string; value: string; sub: string; subColor: RGB; accent: RGB }[] = [
    { label: tr("Tentativas de ataque"), value: d.n(s.attempts.cur), sub: at.t, subColor: at.color, accent: C.navy },
    { label: tr("Barradas automaticamente"), value: d.pct(s.efficacy.pct), sub: s.efficacy.prevPct === null ? tr("sem base de comparação") : tr("período anterior: {0}", [d.pct(s.efficacy.prevPct)]), subColor: C.muted, accent: C.green },
    { label: tr("Incidentes para a equipe"), value: d.n(s.incidents.total), sub: tr("{0} em aberto · {1} resolvidos", [s.incidents.open, s.incidents.resolved]), subColor: C.muted, accent: C.amber },
    { label: tr("Tempo até a primeira resposta"), value: s.response.mttaMin === null ? "—" : tr("{0} min", [s.response.mttaMin]), sub: slaOk === null ? tr("meta: {0} min", [s.response.slaMin]) : slaOk ? tr("meta {0} min: dentro", [s.response.slaMin]) : tr("meta {0} min: fora", [s.response.slaMin]), subColor: slaOk === false ? C.red : slaOk ? C.green : C.muted, accent: C.blue },
  ];
  cards.forEach((c, i) => {
    const x = M + i * (kw + 8);
    d.page.drawRectangle({ x, y: ky - kh, width: kw, height: kh, color: C.white, borderColor: C.line, borderWidth: 0.8 });
    d.page.drawRectangle({ x, y: ky - kh, width: 3, height: kh, color: c.accent });
    d.text(d.fit(c.label, 7.4, d.reg, kw - 16), x + 10, ky - 14, 7.4, d.reg, C.muted);
    d.text(c.value, x + 10, ky - 37, 19, d.bold, C.ink);
    d.text(d.fit(c.sub, 7, d.reg, kw - 16), x + 10, ky - kh + 8, 7, d.reg, c.subColor);
  });
  d.y = ky - kh - 14;

  // Evolução
  d.h2(tr("Evolução das tentativas de ataque"));
  dailyChart(d, m);

  // Origem e saúde por domínio, lado a lado
  const colW = (CW - 16) / 2, y0 = d.y;
  const head = (x: number, t: string) => { d.text(t, x, y0 - 11, 10.5, d.bold, C.navy); d.page.drawLine({ start: { x, y: y0 - 16 }, end: { x: x + colW, y: y0 - 16 }, thickness: 0.6, color: C.line }); };
  head(M, tr("De onde vêm as tentativas"));
  head(M + colW + 16, tr("Saúde por domínio"));
  let yl = y0 - 28;
  for (const c of s.countries.slice(0, 6)) {
    d.text(d.fit(c.name, 8, d.reg, 78), M, yl - 8, 8, d.reg, C.ink);
    const bw = colW - 78 - 34;
    d.page.drawRectangle({ x: M + 78, y: yl - 8, width: bw, height: 7, color: C.line });
    d.page.drawRectangle({ x: M + 78, y: yl - 8, width: Math.max(1, bw * c.share), height: 7, color: C.brand });
    d.textRight(d.pct(c.share * 100, 0), M + colW, yl - 8, 7.6, d.reg, C.muted);
    yl -= 15;
  }
  if (!s.countries.length) d.text(tr("Sem eventos no período."), M, yl - 8, 8, d.reg, C.muted);
  let yr = y0 - 28;
  const xr = M + colW + 16;
  for (const z of s.domains.slice(0, 6)) {
    d.text(d.fit(z.zone, 8, d.bold, colW - 120), xr, yr - 8, 8, d.bold, C.ink);
    d.pill(z.status === "ok" ? tr("Protegido") : z.status === "attention" ? tr("Atenção") : tr("Crítico"), xr + colW - 112, yr - 7, z.status === "ok" ? C.green : z.status === "attention" ? C.amber : C.red, 6.8);
    d.textRight(d.pct(z.efficacy), xr + colW, yr - 8, 7.6, d.reg, C.muted);
    yr -= 15;
  }
  if (s.domains.length > 6) { d.text(tr("+ {0} domínio(s) na seção seguinte", [s.domains.length - 6]), xr, yr - 8, 7.2, d.reg, C.muted); yr -= 12; }
  d.y = Math.min(yl, yr) - 10;

  // O que merece atenção
  d.h2(tr("O que merece atenção"));
  for (const a of s.attention) {
    const col = a.level === "alert" ? C.red : a.level === "warn" ? C.amber : C.green;
    const lines = d.wrap(a.detail, 7.8, d.reg, CW - 28, 3);
    const hh = 14 + lines.length * 10 + 6;
    d.ensure(hh);
    const yy = d.y;
    d.page.drawRectangle({ x: M, y: yy - 14, width: 16, height: 16, color: col });
    d.text(a.level === "ok" ? "ok" : "!", M + (a.level === "ok" ? 3.5 : 6.2), yy - 10.5, 8.5, d.bold, C.white);
    d.text(d.fit(a.title, 9, d.bold, CW - 28), M + 24, yy - 9, 9, d.bold, C.ink);
    lines.forEach((ln, i) => d.text(ln, M + 24, yy - 21 - i * 10, 7.8, d.reg, C.muted));
    d.y -= hh;
  }
  d.para(tr("Resumo calculado a partir dos eventos de segurança já registrados pelo painel. A próxima seção traz o detalhamento."), { size: 7, color: C.muted, gap: 0 });
}

function executive(d: Doc, m: ReportModel) {
  const e = m.exec;
  d.section("1.", tr("Resumo Executivo"));

  // Cartões
  const gw = (CW - 16) / 3, gh = 56;
  const cards: [string, Delta, boolean | null, RGB][] = [
    [tr("Eventos de segurança analisados"), e.totals.events, null, C.navy],
    [tr("Mitigados pelo WAF (bloqueio/desafio)"), e.totals.mitigated, true, C.green],
    [tr("Apenas monitorados (Log)"), e.totals.monitored, null, C.blue],
    [tr("Suspeitos sem bloqueio"), e.totals.escaped, false, C.red],
    [tr("Chegaram à aplicação (2xx/5xx)"), e.totals.reached, false, C.darkred],
    [tr("IPs atacantes distintos"), e.totals.ips, false, C.amber],
  ];
  d.ensure(gh * 2 + 20);
  cards.forEach(([label, delta, good, accent], i) => {
    const x = M + (i % 3) * (gw + 8), y = d.y - Math.floor(i / 3) * (gh + 8);
    d.kpi(x, y, gw, gh, label, delta, good, accent);
  });
  d.y -= gh * 2 + 16;

  // Eficácia
  d.ensure(78);
  const eff = e.efficacy, top = d.y;
  d.page.drawRectangle({ x: M, y: top - 70, width: CW, height: 70, color: C.zebra, borderColor: C.line, borderWidth: 0.6 });
  const color = eff.pct === null ? C.muted : eff.pct >= 95 ? C.green : eff.pct >= 85 ? C.amber : C.red;
  d.text(tr("Eficácia da proteção automática"), M + 12, top - 16, 9, d.bold, C.navy);
  d.text(d.pct(eff.pct), M + 12, top - 48, 26, d.bold, color);
  const prevTxt = eff.prevPct === null ? tr("sem base no período anterior") : tr("período anterior: {0}", [d.pct(eff.prevPct)]);
  d.text(prevTxt, M + 12, top - 62, 7.5, d.reg, C.muted);
  const bx = M + 150, bw = CW - 165;
  d.page.drawRectangle({ x: bx, y: top - 40, width: bw, height: 12, color: C.line });
  if (eff.pct !== null) d.page.drawRectangle({ x: bx, y: top - 40, width: (bw * eff.pct) / 100, height: 12, color });
  d.wrap(tr("{0} ataques contidos pelo WAF · {1} exigem ação manual ou atingiram a aplicação ({2} chegaram com 2xx/5xx)", [d.n(eff.mitigated), d.n(eff.escaped), d.n(e.totals.reached.cur)]), 7.6, d.reg, bw, 2)
    .forEach((ln, i) => d.text(ln, bx, top - 52 - i * 9.5, 7.6, d.reg, C.ink));
  d.y = top - 80;

  // Incidentes
  const inc = e.incidents;
  d.para(tr("Incidentes correlacionados no período: {0} ({1} em aberto, {2} críticos, {3} com requisições suspeitas respondidas com 2xx).", [d.n(inc.total), d.n(inc.open), d.n(inc.critical), d.n(inc.exposed)]), { size: 8.6, color: C.ink, gap: 6 });

  // Principais riscos
  d.h2(tr("Principais riscos abertos"));
  if (!e.risks.length) d.para(tr("Nenhum risco aberto relevante foi identificado no período."), { color: C.muted });
  else {
    d.table(
      [{ h: "#", w: 4, align: "c" }, { h: tr("Risco"), w: 27 }, { h: tr("Impacto potencial no negócio"), w: 40 }, { h: tr("Eventos"), w: 9, align: "r" }, { h: tr("Prior."), w: 8, align: "c" }, { h: tr("Responsável"), w: 14 }],
      e.risks.map((f, i) => [String(i + 1), { t: f.title, bold: true }, f.impact, f.events ? d.n(f.events) : "—", { t: f.priority, bold: true, color: PRIO_COLOR[f.priority] }, f.owners.join(", ")]),
      { size: 7.8, maxLines: 5 },
    );
  }

  // Plano de ação
  const colW = (CW - 12) / 2;
  const planCol = (title: string, sub: string, items: Finding[], pick: (f: Finding) => string | undefined, x: number) => {
    const lines: { t: string; bold?: boolean; color?: RGB; size: number }[] = [];
    for (const f of items) {
      lines.push({ t: `${f.priority}  ${f.title}`, bold: true, size: 8, color: C.ink });
      lines.push({ t: `${firstSentence(pick(f) ?? "")}  [${f.owners.join(", ")}]`, size: 7.6, color: C.muted });
    }
    return { title, sub, x, lines };
  };
  const cols = [
    planCol(tr("Curto prazo — WAF e borda"), tr("dias · mitigação rápida"), e.plan.short.slice(0, 3), (f) => f.waf, M),
    planCol(tr("Médio prazo — código e infraestrutura"), tr("semanas · correção definitiva"), e.plan.medium.slice(0, 3), (f) => f.app, M + colW + 12),
  ];
  // Mede as duas colunas e desenha lado a lado (quebra de página só entre blocos inteiros).
  const measure = (c: (typeof cols)[number]) => c.lines.reduce((s, l) => s + d.wrap(l.t, l.size, l.bold ? d.bold : d.reg, colW - 16).length * l.size * 1.3 + 2, 0) + 38;
  const bh = Math.max(...cols.map(measure), 60);
  d.ensure(bh + 30); // título e quadro ficam na mesma página
  d.h2(tr("Plano de ação imediato"));
  const y0 = d.y;
  for (const c of cols) {
    d.page.drawRectangle({ x: c.x, y: y0 - bh, width: colW, height: bh, color: C.white, borderColor: C.line, borderWidth: 0.8 });
    d.page.drawRectangle({ x: c.x, y: y0 - 3, width: colW, height: 3, color: c === cols[0] ? C.brand : C.blue });
    d.text(c.title, c.x + 8, y0 - 17, 9, d.bold, C.navy);
    d.text(c.sub, c.x + 8, y0 - 28, 7.2, d.reg, C.muted);
    let yy = y0 - 38;
    if (!c.lines.length) d.text(tr("Nada pendente neste período."), c.x + 8, yy - 8, 7.8, d.reg, C.muted);
    for (const l of c.lines) {
      for (const ln of d.wrap(l.t, l.size, l.bold ? d.bold : d.reg, colW - 16)) {
        d.text(ln, c.x + 8, yy - l.size, l.size, l.bold ? d.bold : d.reg, l.color ?? C.ink);
        yy -= l.size * 1.3;
      }
      yy -= 2;
    }
  }
  d.y = y0 - bh - 10;

  // Por zona
  if (e.byZone.length > 1) {
    d.h2(tr("Visão por zona"));
    d.table(
      [{ h: tr("Zona"), w: 30 }, { h: tr("Eventos"), w: 12, align: "r" }, { h: tr("Mitigados"), w: 13, align: "r" }, { h: tr("Sem bloqueio"), w: 14, align: "r" }, { h: tr("Chegaram à app"), w: 15, align: "r" }, { h: tr("Eficácia"), w: 12, align: "r" }],
      e.byZone.slice(0, 15).map((z) => [{ t: z.zone, bold: true }, d.n(z.events), d.n(z.mitigated), d.n(z.escaped), d.n(z.reached), d.pct(z.efficacy)]),
    );
  }
}

function recBlock(d: Doc, f: Finding, text: string, color: RGB) {
  const w = CW - 14;
  const title = f.title;
  const lines = d.wrap(text, 8, d.reg, w);
  const need = 14 + lines.length * 10.8 + 12;
  d.ensure(need);
  d.page.drawRectangle({ x: M, y: d.y - need + 4, width: 3, height: need - 4, color });
  const pw = d.pill(f.priority, M + 10, d.y - 10, PRIO_COLOR[f.priority]);
  d.text(d.fit(title, 8.6, d.bold, CW - pw - 24), M + 10 + pw + 6, d.y - 10, 8.6, d.bold, C.ink);
  let yy = d.y - 14;
  for (const l of lines) { d.text(l, M + 10, yy - 8, 8, d.reg, C.ink); yy -= 10.8; }
  d.text(`${tr("Responsável")}: ${f.owners.join(", ")}`, M + 10, yy - 7, 7.2, d.reg, C.muted);
  d.y -= need + 4;
}

function technical(d: Doc, m: ReportModel) {
  const t = m.tech;
  d.newPage(); // quebra obrigatória entre o resumo executivo e os assuntos técnicos
  d.section("2.", tr("Assuntos Técnicos"));

  d.h2(tr("2.1  Distribuição de ataques por categoria"));
  categoryBars(d, m);

  d.h2(tr("2.2  Tendência diária"));
  dailyChart(d, m);

  d.h2(tr("2.3  Rotas mais atacadas"));
  d.table(
    [{ h: tr("Host"), w: 20 }, { h: tr("Mét."), w: 7 }, { h: tr("Rota (normalizada)"), w: 31 }, { h: tr("Eventos"), w: 10, align: "r" }, { h: tr("Mitig."), w: 9, align: "r" }, { h: tr("S/ bloq."), w: 10, align: "r" }, { h: tr("Chegou"), w: 10, align: "r" }],
    t.endpoints.map((e) => [e.host, e.method, e.path, d.n(e.events), d.n(e.mitigated), { t: d.n(e.escaped), color: e.escaped ? C.red : C.ink }, { t: d.n(e.reached), color: e.reached ? C.darkred : C.ink, bold: e.reached > 0 }]),
    { size: 7.4, maxLines: 3 },
  );

  d.ensure(34 + 14 * Math.min(9, Math.max(t.countries.length, t.asns.length, 1)) + 20);
  d.h2(tr("2.4  Países e ASNs de origem"));
  const half = (CW - 14) / 2, yTop = d.y, page0 = d.pages.length;
  d.table([{ h: tr("País"), w: 40 }, { h: tr("Eventos"), w: 20, align: "r" }, { h: tr("S/ bloq."), w: 20, align: "r" }],
    t.countries.map((c) => [c.name, d.n(c.events), d.n(c.escaped)]), { w: half, size: 7.4 });
  const yLeft = d.y, pageLeft = d.pages.length;
  if (pageLeft === page0) { d.y = yTop; }
  d.table([{ h: "ASN", w: 44 }, { h: tr("Eventos"), w: 20, align: "r" }, { h: tr("S/ bloq."), w: 20, align: "r" }],
    t.asns.map((a) => [`${a.asn} ${a.desc}`.trim(), d.n(a.events), d.n(a.escaped)]), { x: M + half + 14, w: half, size: 7.4, maxLines: 2 });
  if (d.pages.length === pageLeft && pageLeft === page0) d.y = Math.min(d.y, yLeft);

  d.h2(tr("2.5  Diagnóstico: o que não foi mitigado automaticamente"));
  const u = t.unmitigated;
  d.para(tr("{0} evento(s) suspeito(s) não foram bloqueados nem desafiados; {1} deles chegaram à aplicação com resposta 2xx ou 5xx.", [d.n(u.total), d.n(u.reached)]), { size: 9, gap: 5 });
  d.table(
    [{ h: tr("Motivo da falha de mitigação"), w: 33 }, { h: tr("Eventos"), w: 9, align: "r" }, { h: "%", w: 6, align: "r" }, { h: tr("Chegou"), w: 9, align: "r" }, { h: tr("O que significa"), w: 43 }],
    u.reasons.map((r) => [{ t: r.label, bold: true }, d.n(r.events), d.pct(r.share, 0), d.n(r.reached), r.explain]),
    { size: 7.4, maxLines: 5, empty: tr("Nenhum evento suspeito sem bloqueio no período.") },
  );
  d.ensure(40);
  d.para(`${tr("Exposição direta à origem")}: ${u.originExposure.note}${u.originExposure.hosts.length ? ` ${tr("Exemplos: {0}.", [u.originExposure.hosts.slice(0, 4).join(", ")])}` : ""}`, { size: 8.2, color: C.ink, gap: 6 });

  if (u.rules.length) {
    d.h2(tr("Regras em modo detecção e exceções com tráfego suspeito"));
    d.table(
      [{ h: tr("Regra"), w: 46 }, { h: tr("Tipo"), w: 11 }, { h: tr("Fonte"), w: 15 }, { h: tr("Suspeitos"), w: 12, align: "r" }, { h: tr("Chegou"), w: 10, align: "r" }],
      u.rules.map((r) => [r.rule, r.kind === "log" ? tr("Log") : tr("Exceção"), r.source, d.n(r.suspicious), d.n(r.reached)]),
      { size: 7.4, maxLines: 2 },
    );
  }

  d.h2(tr("Evidências sanitizadas"));
  d.para(tr("Rotas normalizadas e parâmetros sem valores. Tokens, senhas, cookies e dados pessoais são mascarados."), { size: 7.8, color: C.muted, gap: 4 });
  d.table(
    [{ h: tr("Mét."), w: 5 }, { h: tr("Host / rota"), w: 32 }, { h: tr("Regra acionada"), w: 20 }, { h: tr("Ação"), w: 12 }, { h: tr("Origem"), w: 6.5, align: "c" }, { h: tr("Eventos"), w: 7.5, align: "r" }, { h: tr("Padrão detectado"), w: 17 }],
    u.evidence.map((e) => [e.method, `${e.host}${e.path}${e.query ? ` ${e.query}` : ""}`, e.rule === "—" ? tr("(nenhuma regra)") : e.rule, e.action, e.originStatus, d.n(e.events), e.match || "—"]),
    { size: 7.1, maxLines: 4, empty: tr("Sem evidências no período.") },
  );

  if (t.posture.some((p) => p.fails.length)) {
    d.h2(tr("Postura de configuração das zonas"));
    d.table([{ h: tr("Zona"), w: 24 }, { h: tr("Nota"), w: 8, align: "c" }, { h: tr("Principais lacunas"), w: 68 }],
      t.posture.filter((p) => p.fails.length).slice(0, 12).map((p) => [{ t: p.zone, bold: true }, `${p.score} (${p.grade})`, p.fails.map((f) => f.title).join("; ")]), { size: 7.4, maxLines: 3 });
  }

  d.h2(tr("2.6  Recomendações de remediação"));
  const waf = t.findings.filter((f) => f.waf), app = t.findings.filter((f) => f.app);
  d.text(tr("Camada WAF e borda (mitigação rápida / virtual patching)"), M, d.y - 10, 9, d.bold, C.brand);
  d.y -= 18;
  if (!waf.length) d.para(tr("Nenhuma ação de borda pendente."), { color: C.muted });
  for (const f of waf) recBlock(d, f, f.waf!, C.brand);
  d.gap(4);
  d.ensure(30);
  d.text(tr("Camada aplicação e infraestrutura (correção definitiva)"), M, d.y - 10, 9, d.bold, C.blue);
  d.y -= 18;
  if (!app.length) d.para(tr("Nenhuma correção de aplicação pendente."), { color: C.muted });
  for (const f of app) recBlock(d, f, f.app!, C.blue);

  d.h2(tr("2.7  Tabela de priorização"));
  d.table(
    [{ h: tr("Prior."), w: 6, align: "c" }, { h: tr("Achado"), w: 26 }, { h: tr("Severid."), w: 8, align: "c" }, { h: tr("Exposição"), w: 9, align: "c" }, { h: tr("Esforço"), w: 7.5, align: "c" }, { h: tr("Responsável"), w: 12 }, { h: tr("Critério de validação"), w: 31 }],
    t.findings.map((f) => [
      { t: f.priority, bold: true, color: PRIO_COLOR[f.priority] }, { t: f.title, bold: true },
      { t: sevLabel(f.severity), bold: true, color: SEV_COLOR[f.severity] }, expLabel(f.exposure), effLabel(f.effort), f.owners.join(", "), f.validate,
    ]),
    { size: 7, maxLines: 4, empty: tr("Sem achados no período.") },
  );

  d.h2(tr("Notas metodológicas"));
  for (const n of m.notes) d.para(`• ${n}`, { size: 7.2, color: C.muted, gap: 0.5 });
}

// ---------------------------------------------------------------- entrada

export async function renderPdf(model: ReportModel, brand: PdfBrand | null = null): Promise<Uint8Array> {
  const d = new Doc(model, brand);
  await d.init();
  d.newPage();
  cover(d, model);
  summaryPage(d, model);
  d.newPage();
  executive(d, model);
  technical(d, model);

  // Cabeçalho/rodapé com "Página X de Y": só se sabe o total no fim.
  const total = d.pages.length;
  const gen = new Date(Date.parse(model.meta.generatedAt) + model.meta.utcOffsetHours * 3600_000).toISOString().slice(0, 16).replace("T", " ");
  d.pages.forEach((p, i) => {
    d.page = p;
    p.drawLine({ start: { x: M, y: 38 }, end: { x: W - M, y: 38 }, thickness: 0.6, color: C.line });
    d.text(maskText(`${model.meta.title} · ${gen} (UTC${model.meta.utcOffsetHours >= 0 ? "+" : "-"}${Math.abs(model.meta.utcOffsetHours)}) · ${tr("Confidencial: uso interno")}`, 140), M, 26, 7, d.reg, C.muted);
    d.textRight(tr("Página {0} de {1}", [i + 1, total]), W - M, 26, 8, d.bold, C.ink);
  });
  return d.pdf.save({ useObjectStreams: false });
}
