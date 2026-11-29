// Resposta a incidentes: preservação de evidências (NDJSON + SHA-256 no R2) e relatório de incidente em PDF.

import { PDFDocument, StandardFonts, rgb, type PDFFont, type PDFPage } from "pdf-lib";
import type { Env } from "./env";
import { tr } from "./i18n";
import { incidentDetail } from "./incidents";
import { playbook } from "./soc";
import { TECHNIQUES } from "./hunting";
import { san } from "./reports/pdf";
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
class W {
  pdf!: PDFDocument; reg!: PDFFont; bold!: PDFFont; page!: PDFPage; y = 0;
  async init(title: string) {
    this.pdf = await PDFDocument.create();
    this.reg = await this.pdf.embedFont(StandardFonts.Helvetica); this.bold = await this.pdf.embedFont(StandardFonts.HelveticaBold);
    this.pdf.setTitle(san(title)); this.pdf.setCreator("Painel WAF");
    this.add();
  }
  add() { this.page = this.pdf.addPage([595, 842]); this.y = 800; }
  line(s: string, o: { size?: number; bold?: boolean; color?: [number, number, number]; indent?: number } = {}) {
    const size = o.size ?? 9, font = o.bold ? this.bold : this.reg, maxW = 515 - (o.indent ?? 0);
    const words = san(s).split(/\s+/); let cur = "";
    const flush = () => {
      if (this.y < 50) this.add();
      this.page.drawText(cur, { x: 40 + (o.indent ?? 0), y: this.y, size, font, color: rgb(...(o.color ?? [0.1, 0.1, 0.12])) });
      this.y -= size + 3.5; cur = "";
    };
    for (const w of words) {
      const t = cur ? cur + " " + w : w;
      if (font.widthOfTextAtSize(t, size) > maxW && cur) { flush(); cur = w; } else cur = t;
    }
    if (cur || !words.length) flush();
  }
  h(s: string) { this.y -= 8; this.line(s, { size: 12, bold: true, color: [0.0, 0.25, 0.5] }); }
}

export async function buildIncidentPdf(env: Env, incidentId: number, actor: string) {
  requireStorage(env);
  const d = await incidentDetail(env, incidentId);
  if (!d) throw bad(tr("incidente não encontrado"), 404);
  const inc: any = d.incident;
  const w = new W();
  await w.init(`Incidente ${incidentId}`);
  w.line(tr("Relatório de incidente #{0}", [incidentId]), { size: 18, bold: true });
  w.line(inc.title, { size: 11, bold: true });
  w.line(`${tr("Zona")}: ${inc.zone_name}  |  ${tr("Severidade")}: ${inc.severity}  |  ${tr("Status")}: ${inc.status}  |  ${tr("Classificação")}: ${inc.classification || "—"}`);
  w.line(`${tr("Período")}: ${inc.first_seen} → ${inc.last_seen}  |  ${tr("Eventos")}: ${inc.events} (${tr("mitigados")} ${inc.mitigated}, ${tr("expostos (origem 2xx)")} ${inc.exposed})`);
  w.line(`${tr("Responsável")}: ${inc.assigned_to || "—"}  |  ${tr("Gerado por")}: ${actor} ${tr("em")} ${new Date().toISOString()}`);

  w.h(tr("1. Linha do tempo"));
  for (const a of [...(d.activity as any[])].reverse().slice(0, 40)) w.line(`${a.at}  ${a.actor}: ${a.text || a.type}`, { indent: 6 });

  w.h(tr("2. Indicadores de comprometimento"));
  w.line(tr("IPs"), { bold: true });
  for (const e of (d.evidence.ips as any[]).slice(0, 25)) w.line(`${e.value}  (${e.country || "?"}, AS${e.asn || "?"})  ${e.n} ${tr("eventos")}`, { indent: 6 });
  w.line(tr("URIs suspeitas"), { bold: true });
  for (const e of (d.evidence.uris as any[]).slice(0, 20)) w.line(`${e.value}  x${e.n}${e.origin_2xx ? "  [2xx]" : ""}`, { indent: 6 });
  w.line("User-Agents", { bold: true });
  for (const e of (d.evidence.uas as any[]).slice(0, 8)) w.line(`${e.value || "—"}  x${e.n}`, { indent: 6 });

  w.h(tr("3. Técnicas MITRE ATT&CK"));
  for (const t of inc.techniques as string[]) { const x = TECHNIQUES[t]; w.line(`${t} ${x?.name || ""} (${x?.tactic || "?"})`, { indent: 6 }); }

  w.h(tr("4. Ações e playbook"));
  const pb = await playbook(env, incidentId);
  for (const s of pb?.steps ?? []) w.line(`[${s.done ? "x" : " "}] ${s.text}${s.done ? ` (${s.by})` : ""}`, { indent: 6 });
  const verdicts = d.verdicts as any[];
  if (verdicts.length) { w.line(tr("Vereditos"), { bold: true }); for (const v of verdicts) w.line(`${v.entity_type}: ${v.value} → ${v.verdict}`, { indent: 6 }); }

  w.h(tr("5. Recomendações"));
  const recs = [tr("Bloquear ou desafiar a origem no WAF após simular o impacto: {0}", [(d.response as any).blockRule.slice(0, 200)])];
  if (inc.exposed > 0) recs.push(tr("Há requisições suspeitas respondidas com 2xx pela origem: revisar a aplicação e os logs dos hosts afetados."));
  recs.push(tr("Monitorar reincidência dos mesmos IOCs por 24 h e manter a watchlist atualizada."));
  for (const r of recs) w.line("- " + r, { indent: 6 });

  const bytes = await w.pdf.save();
  const id = newId();
  return saveFile(env, { id, kind: "incident", zoneId: inc.zone_id, key: `incidents/${incidentId}/${id}.pdf`, filename: `incidente-${incidentId}.pdf`, mime: "application/pdf", bytes, from: inc.first_seen, to: inc.last_seen, by: actor });
}

export type { FileRow };
export { auditAccess };
