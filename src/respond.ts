// Resposta a incidentes: preservação de evidências (NDJSON + SHA-256 no R2) e relatório de incidente em PDF.
// O PDF reaproveita a paleta/branding (logo, fonte) dos relatórios semanal/mensal e inclui, quando disponível,
// o resumo gerado por IA (Workers AI) — acionado automaticamente ao gerar o relatório.

import { PDFDocument, StandardFonts, type PDFFont, type PDFImage, type PDFPage, type RGB } from "pdf-lib";
import fontkit from "@pdf-lib/fontkit";
import type { Env } from "./env";
import { tr } from "./i18n";
import { CLASS_PT, STATUS_PT, incidentAiPrompt, incidentDetail } from "./incidents";
import { aiSummary } from "./detect";
import type { Unavailable } from "./avail";
import { playbook } from "./soc";
import { TECHNIQUES } from "./hunting";
import { C, hex, san } from "./reports/pdf";
import { loadBrand, type PdfBrand } from "./branding";
import { newId, requireStorage, saveFile, auditAccess, type FileRow } from "./storage";

const MAX_ROWS = 5000;
const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });

async function loadInc(env: Env, id: number) {
  const inc = await env.DB.prepare("SELECT * FROM incidents WHERE id = ?").bind(id).first<any>();
  if (!inc) throw bad(tr("incidente não encontrado"), 404);
  return inc;
}

export async function snapshotEvidence(env: Env, incidentId: number, actor: string, reason = "manual") {
  requireStorage(env);
  const inc = await loadInc(env, incidentId);
  let ips: string[] = [];
  try { ips = JSON.parse(inc.ips_json || "[]"); } catch { /* vazio */ }
  if (!ips.length) throw bad(tr("O incidente não tem IPs para preservar."));
  const ph = ips.map(() => "?").join(",");
  const rows = (await env.DB.prepare(
    `SELECT * FROM security_events WHERE zone_id = ? AND client_ip IN (${ph}) AND datetime >= ? AND datetime <= ? ORDER BY datetime LIMIT ${MAX_ROWS}`)
    .bind(inc.zone_id, ...ips, inc.first_seen, inc.last_seen).all<any>()).results;
  const header = { type: "evidence-header", incident: incidentId, zone_id: inc.zone_id, window: [inc.first_seen, inc.last_seen], ips, rows: rows.length, truncated: rows.length >= MAX_ROWS, reason, by: actor, at: new Date().toISOString() };
  const body = [header, ...rows].map((r) => JSON.stringify(r)).join("\n") + "\n";
  const id = newId();
  const f = await saveFile(env, { id, kind: "evidence", zoneId: inc.zone_id, key: `evidence/${incidentId}/${id}.ndjson`, filename: `incidente-${incidentId}-evidencias.ndjson`,
    mime: "application/x-ndjson", bytes: new TextEncoder().encode(body), from: inc.first_seen, to: inc.last_seen, by: actor });
  await env.DB.prepare("INSERT INTO incident_activity (incident_id, at, actor, type, text) VALUES (?,?,?,?,?)")
    .bind(incidentId, new Date().toISOString(), actor, "comment", tr("Evidências preservadas ({0} eventos, SHA-256 {1})", [rows.length, f.sha256.slice(0, 16)])).run();
  return f;
}

export async function listIncidentFiles(env: Env, incidentId: number) {
  return (await env.DB.prepare(
    `SELECT id, kind, filename, size_bytes, sha256, created_at, created_by, zone_id FROM report_files
      WHERE kind IN ('evidence','incident') AND (r2_key LIKE ? OR r2_key LIKE ?) ORDER BY created_at DESC LIMIT 50`)
    .bind(`evidence/${incidentId}/%`, `incidents/${incidentId}/%`).all()).results;
}

// ------------------------------------------------------------------ PDF

const W_PT = 595.28, H_PT = 841.89, M = 40, CW = W_PT - 2 * M;
const TOP = H_PT - 50, BOTTOM = 50;

const SEV_COLOR: Record<string, RGB> = { "Crítica": C.darkred, "Alta": C.red, "Média": C.amber, "Baixa": C.gray };
const STATUS_COLOR: Record<string, RGB> = { new: C.blue, active: C.amber, resolved: C.green };
const CLASS_COLOR: Record<string, RGB> = { true_positive: C.red, false_positive: C.green, informational: C.blue, "": C.gray };
const PHASE_PT: Record<string, string> = { contencao: tr("Contenção"), erradicacao: tr("Erradicação"), recuperacao: tr("Recuperação") };
const PHASE_COLOR: Record<string, RGB> = { contencao: C.red, erradicacao: C.amber, recuperacao: C.green };

type Cell = string | { t: string; color?: RGB; bold?: boolean };
interface Col { h: string; w: number; align?: "l" | "r" | "c" }

/** Escritor de PDF do relatório de incidente: mesma paleta/branding dos relatórios semanal/mensal, layout próprio. */
class Doc {
  pdf!: PDFDocument;
  reg!: PDFFont;
  bold!: PDFFont;
  pages: PDFPage[] = [];
  page!: PDFPage;
  y = TOP;
  logo: PDFImage | null = null;

  async init(title: string, brand: PdfBrand | null) {
    this.pdf = await PDFDocument.create();
    try {
      if (brand?.font) {
        this.pdf.registerFontkit(fontkit);
        this.reg = await this.pdf.embedFont(brand.font.regular, { subset: true });
        this.bold = await this.pdf.embedFont(brand.font.bold, { subset: true });
      }
    } catch (e) { console.error("fonte do PDF de incidente (usando Helvetica):", (e as Error).message); }
    if (!this.reg || !this.bold) {
      this.reg = await this.pdf.embedFont(StandardFonts.Helvetica);
      this.bold = await this.pdf.embedFont(StandardFonts.HelveticaBold);
    }
    try {
      if (brand?.logo) this.logo = brand.logo.mime === "image/png" ? await this.pdf.embedPng(brand.logo.bytes) : await this.pdf.embedJpg(brand.logo.bytes);
    } catch (e) { console.error("logo do PDF de incidente (ignorada):", (e as Error).message); }
    this.pdf.setTitle(san(title));
    this.pdf.setCreator("Painel WAF");
    this.pdf.setProducer("Painel WAF (pdf-lib)");
  }

  n = (v: number) => Math.round(v).toLocaleString("pt-BR");

  newPage(contTitle?: string) {
    this.page = this.pdf.addPage([W_PT, H_PT]);
    this.pages.push(this.page);
    this.y = TOP;
    if (this.pages.length > 1 && contTitle) {
      this.text(contTitle, M, H_PT - 30, 8, this.bold, C.muted);
      this.page.drawLine({ start: { x: M, y: H_PT - 36 }, end: { x: W_PT - M, y: H_PT - 36 }, thickness: 0.6, color: C.line });
      this.y = H_PT - 50;
    }
  }
  ensure(h: number, contTitle?: string) { if (this.y - h < BOTTOM) this.newPage(contTitle); }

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
      while (font.widthOfTextAtSize(w, size) > maxW) {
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
  para(s: string, o: { size?: number; font?: PDFFont; color?: RGB; x?: number; w?: number; gap?: number; lead?: number; contTitle?: string } = {}) {
    const size = o.size ?? 9, font = o.font ?? this.reg, w = o.w ?? CW, x = o.x ?? M, lead = o.lead ?? size * 1.35;
    const lines = this.wrap(s, size, font, w);
    for (const l of lines) {
      this.ensure(lead, o.contTitle);
      this.text(l, x, this.y - size, size, font, o.color ?? C.ink);
      this.y -= lead;
    }
    this.y -= o.gap ?? 3;
  }

  section(num: string, title: string) {
    this.ensure(40);
    this.page.drawRectangle({ x: M, y: this.y - 20, width: 4, height: 20, color: C.brand });
    this.text(`${num}  ${title}`, M + 12, this.y - 15, 14, this.bold, C.navy);
    this.y -= 30;
  }
  h2(title: string, contTitle?: string) {
    this.ensure(36, contTitle);
    this.y -= 4;
    this.text(title, M, this.y - 11, 10.5, this.bold, C.navy);
    this.page.drawLine({ start: { x: M, y: this.y - 16 }, end: { x: W_PT - M, y: this.y - 16 }, thickness: 0.6, color: C.line });
    this.y -= 24;
  }
  pill(label: string, x: number, y: number, color: RGB, size = 7.2) {
    const t = san(label);
    const w = this.bold.widthOfTextAtSize(t, size) + 10;
    this.page.drawRectangle({ x, y: y - 2.5, width: w, height: size + 5, color, borderWidth: 0 });
    this.text(t, x + 5, y + 0.5, size, this.bold, C.white);
    return w;
  }

  table(cols: Col[], rows: Cell[][], o: { size?: number; x?: number; w?: number; maxLines?: number; empty?: string; contTitle?: string } = {}) {
    const size = o.size ?? 7.8, x0 = o.x ?? M, tw = o.w ?? CW, pad = 3.2, lead = size * 1.28;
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
      this.ensure(hh + firstH, o.contTitle);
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
    if (!rows.length) { this.para(o.empty ?? tr("Sem dados."), { size: 8.5, color: C.muted, x: x0, w: tw }); return; }
    header();
    rows.forEach((row, ri) => {
      const cells = rowCells(row);
      const rh = Math.max(...cells.map((c) => c.lines.length)) * lead + 2 * pad;
      if (this.y - rh < BOTTOM) { this.newPage(o.contTitle); header(); }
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

  kpi(x: number, y: number, w: number, h: number, label: string, value: string, sub: string, subColor: RGB, accent: RGB) {
    this.page.drawRectangle({ x, y: y - h, width: w, height: h, color: C.white, borderColor: C.line, borderWidth: 0.8 });
    this.page.drawRectangle({ x, y: y - h, width: 3, height: h, color: accent });
    this.text(this.fit(label, 7.6, this.reg, w - 16), x + 10, y - 14, 7.6, this.reg, C.muted);
    this.text(value, x + 10, y - 36, 18, this.bold, C.ink);
    this.text(this.fit(sub, 7, this.reg, w - 16), x + 10, y - h + 8, 7, this.reg, subColor);
  }
}

const esc = (f: number) => f > 0;

function header(d: Doc, inc: any) {
  const p = d.page;
  const bandH = 96;
  p.drawRectangle({ x: 0, y: H_PT - bandH, width: W_PT, height: bandH, color: C.navy });
  p.drawRectangle({ x: 0, y: H_PT - bandH - 4, width: W_PT, height: 4, color: C.brand });
  const hasLogo = !!d.logo;
  const titleMaxW = hasLogo ? CW - 134 : CW;
  d.text(tr("RELATÓRIO DE INCIDENTE").toUpperCase(), M, H_PT - 30, 9, d.bold, C.brand);
  d.text(d.fit(`#${inc.id}  ${inc.title}`, 17, d.bold, titleMaxW), M, H_PT - 52, 17, d.bold, C.white);
  d.text(d.fit(`${inc.zone_name} · ${inc.first_seen} → ${inc.last_seen}`, 9.5, d.reg, titleMaxW), M, H_PT - 70, 9.5, d.reg, hex("#cfd8e3"));
  let x = M;
  x += d.pill(inc.severity, x, H_PT - 88, SEV_COLOR[inc.severity] || C.gray) + 6;
  x += d.pill(STATUS_PT[inc.status] || inc.status, x, H_PT - 88, STATUS_COLOR[inc.status] || C.gray) + 6;
  if (inc.classification) d.pill(CLASS_PT[inc.classification] || inc.classification, x, H_PT - 88, CLASS_COLOR[inc.classification] || C.gray);
  if (d.logo) {
    const bw = 118, bh = 60, bx = W_PT - M - bw, by = H_PT - 12 - bh - 6;
    p.drawRectangle({ x: bx, y: by, width: bw, height: bh, color: C.white, borderColor: C.line, borderWidth: 0.5 });
    const sc = Math.min((bw - 14) / d.logo.width, (bh - 14) / d.logo.height);
    p.drawImage(d.logo, { x: bx + (bw - d.logo.width * sc) / 2, y: by + (bh - d.logo.height * sc) / 2, width: d.logo.width * sc, height: d.logo.height * sc });
  }
  d.y = H_PT - bandH - 20;
}

/** Monta os bytes do PDF a partir de dados já carregados (sem acesso a env/D1/R2) — função pura, fácil de testar. */
export async function renderIncidentPdf(incidentId: number, det: NonNullable<Awaited<ReturnType<typeof incidentDetail>>>, pb: Awaited<ReturnType<typeof playbook>>, ai: any, brand: PdfBrand | null, actor: string): Promise<Uint8Array> {
  const inc: any = det.incident;
  const contTitle = tr("Incidente #{0} · {1}", [incidentId, inc.zone_name]);
  const d = new Doc();
  await d.init(`Incidente ${incidentId}`, brand);
  d.newPage();
  header(d, inc);

  // KPIs
  const kw = (CW - 24) / 4, kh = 58, ky = d.y;
  const durMin = Math.max(0, Math.round((Date.parse(inc.last_seen) - Date.parse(inc.first_seen)) / 60000));
  const dur = durMin >= 120 ? tr("{0} h", [Math.round(durMin / 60)]) : tr("{0} min", [durMin]);
  const cards: [string, string, string, RGB, RGB][] = [
    [tr("Eventos"), d.n(inc.events), tr("no período"), C.muted, C.navy],
    [tr("Mitigados"), d.n(inc.mitigated), tr("bloqueio/desafio"), C.green, C.green],
    [tr("Expostos (2xx)"), d.n(inc.exposed), esc(inc.exposed) ? tr("chegaram à origem") : tr("nenhum"), esc(inc.exposed) ? C.red : C.muted, esc(inc.exposed) ? C.red : C.amber],
    [tr("Duração"), dur, tr("Responsável: {0}", [inc.assigned_to || "—"]), C.muted, C.blue],
  ];
  cards.forEach(([label, value, sub, subColor, accent], i) => d.kpi(M + i * (kw + 8), ky, kw, kh, label, value, sub, subColor, accent));
  d.y = ky - kh - 16;

  // 1. Linha do tempo
  d.section("1.", tr("Linha do tempo"));
  const act = [...(det.activity as any[])].reverse().slice(0, 40);
  d.table([{ h: tr("Data/hora"), w: 22 }, { h: tr("Ator"), w: 22 }, { h: tr("Evento"), w: 56 }],
    act.map((a) => [a.at, a.actor, a.text || a.type]), { size: 7.6, maxLines: 3, contTitle, empty: tr("Sem atividade registrada.") });

  // 2. Indicadores de comprometimento
  d.section("2.", tr("Indicadores de comprometimento"));
  d.h2(tr("IPs"), contTitle);
  const ips = (det.evidence.ips as any[]).slice(0, 25);
  d.table([{ h: "IP", w: 20 }, { h: tr("País"), w: 10, align: "c" }, { h: "ASN", w: 12, align: "r" }, { h: tr("Eventos"), w: 14, align: "r" }],
    ips.map((e) => [{ t: e.value, bold: true }, e.country || "—", e.asn ? `AS${e.asn}` : "—", d.n(e.n)]), { size: 7.6, contTitle, empty: tr("Sem IPs associados.") });
  d.h2(tr("URIs suspeitas"), contTitle);
  const uris = (det.evidence.uris as any[]).slice(0, 20);
  d.table([{ h: "URI", w: 60 }, { h: tr("Eventos"), w: 15, align: "r" }, { h: tr("Chegou (2xx)"), w: 25, align: "c" }],
    uris.map((e) => [e.value || "—", d.n(e.n), { t: e.origin_2xx ? tr("sim") : "—", color: e.origin_2xx ? C.red : C.muted, bold: !!e.origin_2xx }]),
    { size: 7.4, maxLines: 2, contTitle, empty: tr("Nenhuma URI suspeita.") });
  d.h2(tr("User-Agents"), contTitle);
  const uas = (det.evidence.uas as any[]).slice(0, 8);
  d.table([{ h: "User-Agent", w: 80 }, { h: tr("Eventos"), w: 20, align: "r" }],
    uas.map((e) => [e.value || "—", d.n(e.n)]), { size: 7.4, maxLines: 2, contTitle, empty: tr("Sem registro de User-Agent.") });

  // 3. Técnicas MITRE ATT&CK
  d.section("3.", tr("Técnicas MITRE ATT&CK"));
  const techs: string[] = inc.techniques;
  d.table([{ h: "ID", w: 14 }, { h: tr("Técnica"), w: 46 }, { h: tr("Tática"), w: 40 }],
    techs.map((t) => { const x = TECHNIQUES[t]; return [{ t, bold: true, color: C.brand }, x?.name || "—", x?.tactic || "—"]; }),
    { size: 7.8, contTitle, empty: tr("Nenhuma técnica correlacionada.") });

  // 4. Ações e playbook
  d.section("4.", tr("Ações e playbook"));
  d.ensure(20, contTitle);
  if (!pb?.steps?.length) d.para(tr("Nenhuma etapa de playbook aplicável."), { size: 8.5, color: C.muted });
  for (const s of pb?.steps ?? []) {
    const lines = d.wrap(s.text, 8.4, d.reg, CW - 100);
    const hh = Math.max(16, lines.length * 11.5);
    d.ensure(hh + 2, contTitle);
    const yy = d.y;
    d.page.drawRectangle({ x: M, y: yy - 11, width: 10, height: 10, color: s.done ? C.green : C.white, borderColor: s.done ? C.green : C.line, borderWidth: 1 });
    if (s.done) d.text("x", M + 2.3, yy - 10, 7.5, d.bold, C.white);
    const pw = d.pill(PHASE_PT[s.phase] || s.phase, M + 16, yy - 8.5, PHASE_COLOR[s.phase] || C.gray, 6.4);
    lines.forEach((ln, i) => d.text(ln, M + 16 + pw + 6, yy - 8 - i * 11.5, 8.4, d.reg, C.ink));
    if (s.done && s.by) d.text(tr("concluído por {0}", [s.by]), M + 16 + pw + 6, yy - 8 - lines.length * 11.5, 7, d.reg, C.muted);
    d.y -= hh + (s.done && s.by ? 11 : 2);
  }
  const verdicts = det.verdicts as any[];
  if (verdicts.length) {
    d.h2(tr("Vereditos"), contTitle);
    d.table([{ h: tr("Tipo"), w: 20 }, { h: tr("Valor"), w: 50 }, { h: tr("Veredito"), w: 30 }],
      verdicts.map((v) => [v.entity_type, v.value, { t: v.verdict, bold: true }]), { size: 7.8, contTitle });
  }

  // 5. Resumo por IA
  d.section("5.", tr("Resumo por IA"));
  const box = (lines: string[], tone: { bg: RGB; border: RGB }, footer?: string) => {
    const size = 8.6, lead = size * 1.4, pad = 12;
    const h = lines.length * lead + 2 * pad + (footer ? 16 : 0);
    d.ensure(h + 6, contTitle);
    const top = d.y;
    d.page.drawRectangle({ x: M, y: top - h, width: CW, height: h, color: tone.bg, borderColor: tone.border, borderWidth: 0.8 });
    d.page.drawRectangle({ x: M, y: top - h, width: 3, height: h, color: tone.border });
    let yy = top - pad - size;
    for (const l of lines) { d.text(l, M + pad + 4, yy, size, d.reg, C.ink); yy -= lead; }
    if (footer) d.text(footer, M + pad + 4, top - h + 7, 7, d.reg, C.muted);
    d.y = top - h - 10;
  };
  if (ai?.available) {
    const lines = d.wrap(ai.summary || "", 8.6, d.reg, CW - 32, 30);
    box(lines, { bg: hex("#eef4ff"), border: C.blue }, ai.note || tr("Gerado por IA (Workers AI), com dados mascarados. Revise antes de usar."));
  } else {
    box(d.wrap(tr("Resumo por IA indisponível: {0}", [String(ai?.message || tr("recurso não configurado."))]), 8.6, d.reg, CW - 32, 4),
      { bg: C.zebra, border: C.line }, ai?.hint);
  }

  // 6. Recomendações
  d.section("6.", tr("Recomendações"));
  const recs: { t: string; color: RGB }[] = [
    { t: tr("Bloquear ou desafiar a origem no WAF após simular o impacto: {0}", [String((det.response as any).blockRule).slice(0, 200)]), color: C.brand },
  ];
  if (inc.exposed > 0) recs.push({ t: tr("Há requisições suspeitas respondidas com 2xx pela origem: revisar a aplicação e os logs dos hosts afetados."), color: C.red });
  recs.push({ t: tr("Monitorar reincidência dos mesmos IOCs por 24 h e manter a watchlist atualizada."), color: C.blue });
  for (const r of recs) {
    const lines = d.wrap(r.t, 8.6, d.reg, CW - 20);
    const hh = lines.length * 12.5 + 10;
    d.ensure(hh, contTitle);
    d.page.drawRectangle({ x: M, y: d.y - hh + 4, width: 3, height: hh - 4, color: r.color });
    let yy = d.y - 10;
    for (const l of lines) { d.text(l, M + 12, yy, 8.6, d.reg, C.ink); yy -= 12.5; }
    d.y -= hh + 4;
  }

  // Cabeçalho de continuação + rodapé com "Página X de Y"
  const total = d.pages.length;
  const gen = new Date().toISOString().slice(0, 16).replace("T", " ");
  d.pages.forEach((p, i) => {
    d.page = p;
    p.drawLine({ start: { x: M, y: 38 }, end: { x: W_PT - M, y: 38 }, thickness: 0.6, color: C.line });
    d.text(`${contTitle} · ${tr("Gerado em")} ${gen} UTC · ${tr("Gerado por")} ${actor} · ${tr("Confidencial: uso interno")}`.slice(0, 150), M, 26, 7, d.reg, C.muted);
    d.textRight(tr("Página {0} de {1}", [i + 1, total]), W_PT - M, 26, 8, d.bold, C.ink);
  });

  return d.pdf.save({ useObjectStreams: false });
}

export async function buildIncidentPdf(env: Env, incidentId: number, actor: string): Promise<{ file: FileRow; ai: any }> {
  requireStorage(env);
  const det = await incidentDetail(env, incidentId);
  if (!det) throw bad(tr("incidente não encontrado"), 404);
  const inc: any = det.incident;

  // Resumo por IA: acionado junto com o relatório (melhor esforço — franquia/plano ausente não impede o PDF).
  let ai: any;
  try { ai = await aiSummary(env, incidentAiPrompt(det), actor); }
  catch (e) { ai = { available: false, reason: "config", message: (e as Error).message } satisfies Unavailable; }

  const [pb, brand] = await Promise.all([playbook(env, incidentId), loadBrand(env)]);
  const bytes = await renderIncidentPdf(incidentId, det, pb, ai, brand, actor);

  if (ai?.available) {
    await env.DB.prepare("INSERT INTO incident_activity (incident_id, at, actor, type, text) VALUES (?,?,?,?,?)")
      .bind(incidentId, new Date().toISOString(), actor, "comment", tr("Resumo por IA gerado e incluído no relatório.")).run().catch(() => {});
  }

  const id = newId();
  const file = await saveFile(env, { id, kind: "incident", zoneId: inc.zone_id, key: `incidents/${incidentId}/${id}.pdf`, filename: `incidente-${incidentId}.pdf`, mime: "application/pdf", bytes, from: inc.first_seen, to: inc.last_seen, by: actor });
  return { file, ai };
}

export type { FileRow };
export { auditAccess };
