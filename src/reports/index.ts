// Relatórios semanal e mensal do WAF em PDF.
//  - Agregador (aggregate.ts) → analisador (analyze.ts) → modelo JSON → renderizador PDF (pdf.ts).
//  - Gatilho: sob demanda (API) e agendado (cron com envio por e-mail), configurado na aba Relatórios.

import type { Env } from "../env";
import { tr, runWithLang, type Lang } from "../i18n";
import { guardReport, QuotaError } from "../usage";
import { computePosture } from "../posture";
import { loadAlertCfg } from "../alerts";
import { aggregate } from "./aggregate";
import { buildSummary } from "./summary";
import { buildModel, type Period, type PostureLite } from "./analyze";
import { renderPdf } from "./pdf";
import { loadBrand } from "../branding";
import { artifactKey, newId, pruneReports, reportKey, saveFile, storageReady, type FileRow } from "../storage";
import { maskText } from "./mask";
import { htmlEscape } from "../../shared/util";
import type { Kind, ReportModel } from "./types";

const HOUR = 3600_000, DAY = 24 * HOUR;
const MAX_ZONES = 40;

export const utcOffset = (env: Env) => {
  const n = Number(env.REPORT_UTC_OFFSET ?? -3);
  return Number.isFinite(n) ? Math.min(14, Math.max(-12, n)) : -3;
};

// ---------------------------------------------------------------- períodos

/** Meia-noite local (no fuso do relatório) do dia que contém `ms`, em ms UTC. */
function localMidnight(ms: number, off: number) {
  const d = new Date(ms + off * HOUR);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate()) - off * HOUR;
}
function monthStart(ms: number, off: number, shift = 0) {
  const d = new Date(ms + off * HOUR);
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + shift, 1) - off * HOUR;
}
const iso = (ms: number) => new Date(ms).toISOString();

export interface PeriodOpts { kind: Kind; mode?: "closed" | "rolling"; end?: string | null }

export function resolvePeriod(env: Env, o: PeriodOpts, nowMs = Date.now()): Omit<Period, "lang"> {
  const off = utcOffset(env);
  const mode = o.mode === "rolling" ? "rolling" : "closed";
  let from: number, to: number, prevFrom: number;
  const endParam = o.end && /^\d{4}-\d{2}-\d{2}$/.test(o.end) ? Date.parse(`${o.end}T00:00:00Z`) - off * HOUR : null;
  if (o.kind === "weekly") {
    if (endParam !== null) to = Math.min(endParam, nowMs);
    else if (mode === "rolling") to = nowMs;
    else {
      const today = localMidnight(nowMs, off);
      const dow = new Date(today + off * HOUR).getUTCDay(); // 0 = domingo
      to = today - ((dow + 6) % 7) * DAY; // última segunda-feira 00:00 local
    }
    from = to - 7 * DAY; prevFrom = from - 7 * DAY;
  } else if (endParam !== null || mode === "rolling") {
    to = endParam !== null ? Math.min(endParam, nowMs) : nowMs;
    from = to - 30 * DAY; prevFrom = from - 30 * DAY;
  } else {
    to = monthStart(nowMs, off, 0);
    from = monthStart(nowMs, off, -1);
    prevFrom = monthStart(nowMs, off, -2);
  }
  return { kind: o.kind, from: iso(from), to: iso(to), prevFrom: iso(prevFrom), utcOffsetHours: off };
}

// ---------------------------------------------------------------- geração

export interface BuildOpts extends PeriodOpts { zones: string[] | "all"; allowed: string[] | null; lang: Lang }

export async function listZoneIds(env: Env, want: string[] | "all", allowed: string[] | null): Promise<string[]> {
  const r = await env.DB.prepare("SELECT id FROM zones ORDER BY name").all<{ id: string }>();
  let ids = r.results.map((z) => z.id);
  if (allowed !== null) ids = ids.filter((id) => allowed.includes(id));
  if (want !== "all") ids = ids.filter((id) => want.includes(id));
  return ids.slice(0, MAX_ZONES);
}

export async function buildReportModel(env: Env, o: BuildOpts): Promise<ReportModel> {
  const ids = await listZoneIds(env, o.zones, o.allowed);
  if (!ids.length) throw Object.assign(new Error(tr("Nenhuma zona disponível para o relatório.")), { status: 404 });
  const per = resolvePeriod(env, o);
  const hours = Math.ceil((Date.now() - Date.parse(per.prevFrom)) / HOUR);
  await guardReport(env, env.DB, ids, hours, 10);
  const raw = await aggregate(env, ids, per);
  const posture: PostureLite[] = [];
  for (const z of raw.zones.slice(0, 12)) {
    try {
      const p = await computePosture(env, z.id);
      posture.push({ zone: z.name, score: p.score, grade: p.grade, checks: p.checks });
    } catch { /* zona sem configuração sincronizada */ }
  }
  const base = runWithLang(o.lang, () => buildModel(raw, { ...per, lang: o.lang }, posture));
  const summary = await runWithLang(o.lang, () => buildSummary(env, base, ids));
  return { ...base, summary };
}

export async function buildReportPdf(env: Env, o: BuildOpts) {
  const model = await buildReportModel(env, o);
  const brand = await loadBrand(env); // logo e fonte do painel; nunca lança (sem logo/fonte, PDF padrão)
  const bytes = await runWithLang(o.lang, () => renderPdf(model, brand));
  const day = (s: string) => s.slice(0, 10);
  const scope = model.meta.zones.length === 1 ? model.meta.zones[0].replace(/[^a-z0-9.-]/gi, "_") : "todas-as-zonas";
  const filename = `relatorio-${model.meta.kind === "weekly" ? "semanal" : "mensal"}-waf-${scope}-${day(model.meta.from)}_${day(model.meta.to)}.pdf`;
  return { model, bytes, filename };
}

// ---------------------------------------------------------------- persistência no R2

export const csvCell = (v: unknown) => {
  let t = String(v ?? "").replace(/\r?\n/g, " ");
  if (/^[=+\-@\t]/.test(t)) t = `'${t}`; // evita fórmula ao abrir o CSV numa planilha
  return /[",;]/.test(t) ? `"${t.replace(/"/g, '""')}"` : t;
};
const csv = (head: string[], rows: unknown[][]) => `\ufeff${[head, ...rows].map((r) => r.map(csvCell).join(",")).join("\r\n")}\r\n`;

/** Guarda o PDF e os anexos (evidências e priorização, já mascarados) no R2 e registra em report_files. */
export async function persistReport(env: Env, model: ReportModel, bytes: Uint8Array, filename: string, zoneId: string, by: string): Promise<FileRow | null> {
  if (!storageReady(env)) return null;
  const id = newId();
  const kind = model.meta.kind;
  const enc = new TextEncoder();
  const row = await saveFile(env, {
    id, kind, zoneId, key: reportKey(kind, zoneId, model.meta.from, id), filename, mime: "application/pdf", bytes,
    from: model.meta.from, to: model.meta.to, by,
  });
  const base = filename.replace(/\.pdf$/i, "");
  const files: [string, string][] = [
    [`${base}-evidencias.csv`, csv(["host", "method", "route", "query_keys", "rule", "action", "origin_status", "events", "pattern", "category", "reason"],
      model.tech.unmitigated.evidence.map((e) => [e.host, e.method, e.path, e.query, e.rule, e.action, e.originStatus, e.events, maskText(e.match, 120), e.category, e.reason]))],
    [`${base}-priorizacao.csv`, csv(["priority", "severity", "exposure", "effort", "finding", "events", "owners", "validation"],
      model.tech.findings.map((f) => [f.priority, f.severity, f.exposure, f.effort, f.title, f.events, f.owners.join("/"), f.validate]))],
  ];
  for (const [name, text] of files) {
    await saveFile(env, { kind: "artifact", zoneId, parentId: id, key: artifactKey(id, name), filename: name, mime: "text/csv; charset=utf-8", bytes: enc.encode(text), from: model.meta.from, to: model.meta.to, by }).catch((e) => console.error("anexo:", (e as Error).message));
  }
  return row;
}

/** Um relatório por usuário a cada 30 s: o PDF é pesado (várias leituras no D1). */
export async function reportRateLimit(env: Env, who: { email: string }, seconds = 30) {
  const id = `user:${who.email.toLowerCase()}`;
  const row = await env.DB.prepare("SELECT last_run FROM sync_state WHERE zone_id = ? AND kind = 'report'").bind(id).first<{ last_run: string | null }>().catch(() => null);
  const wait = (row?.last_run ? Date.parse(row.last_run) : 0) + seconds * 1000 - Date.now();
  if (wait > 0) throw Object.assign(new Error(tr("Aguarde {0} s para gerar outro relatório.", [Math.ceil(wait / 1000)])), { status: 429 });
  await env.DB.prepare("INSERT INTO sync_state (zone_id, kind, last_run) VALUES (?, 'report', ?) ON CONFLICT(zone_id, kind) DO UPDATE SET last_run = excluded.last_run")
    .bind(id, new Date().toISOString()).run().catch(() => null);
}

// ---------------------------------------------------------------- configuração do agendamento

export interface ReportCfg { weekly: boolean; monthly: boolean; to: string[]; hourLocal: number }

const EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/;

export async function loadReportCfg(env: Env): Promise<ReportCfg & { from: string; fallbackTo: string[] }> {
  const m = new Map<string, string>();
  try {
    const r = await env.DB.prepare("SELECT key, value FROM alert_config WHERE key IN ('report_weekly','report_monthly','report_to','email_to','email_from')").all<{ key: string; value: string }>();
    for (const x of r.results) m.set(x.key, x.value);
  } catch { /* migração 0006 ausente */ }
  const list = (s?: string) => (s || "").split(",").map((x) => x.trim()).filter(Boolean);
  return {
    weekly: m.get("report_weekly") === "1", monthly: m.get("report_monthly") === "1",
    to: list(m.get("report_to")), fallbackTo: list(m.get("email_to")), from: m.get("email_from") || "", hourLocal: 8,
  };
}

export async function reportsView(env: Env) {
  const c = await loadReportCfg(env);
  let log: unknown[] = [];
  try { log = (await env.DB.prepare("SELECT at, title, channels, result FROM alert_log WHERE type = 'report' ORDER BY id DESC LIMIT 10").all()).results; } catch { /* sem tabela */ }
  const alerts = await loadAlertCfg(env).catch(() => null);
  return {
    weekly: c.weekly, monthly: c.monthly, to: c.to, effectiveTo: c.to.length ? c.to : c.fallbackTo, from: c.from,
    bindingPresent: !!env.EMAIL, lang: alerts?.lang ?? "pt", utcOffsetHours: utcOffset(env), hourLocal: c.hourLocal, log,
  };
}

export async function saveReportCfg(env: Env, actor: string, body: any) {
  const sets: [string, string][] = [];
  if (body.weekly !== undefined) sets.push(["report_weekly", body.weekly ? "1" : "0"]);
  if (body.monthly !== undefined) sets.push(["report_monthly", body.monthly ? "1" : "0"]);
  if (body.to !== undefined) {
    const list = String(body.to).split(/[,\s;]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
    for (const e of list) if (!EMAIL_RE.test(e) || e.length > 120) throw Object.assign(new Error(tr("E-mail inválido: {0}", [e.slice(0, 60)])), { status: 400 });
    if (list.length > 10) throw Object.assign(new Error(tr("No máximo 10 destinatários.")), { status: 400 });
    sets.push(["report_to", [...new Set(list)].join(",")]);
  }
  const now = new Date().toISOString();
  for (const [k, v] of sets) {
    await env.DB.prepare("INSERT INTO alert_config (key, value, updated_at, updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by")
      .bind(k, v, now, actor).run();
  }
  return reportsView(env);
}

// ---------------------------------------------------------------- e-mail e agendamento

function b64(bytes: Uint8Array) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
const esc = htmlEscape;

/** Um PDF íntegro tem cabeçalho %PDF- e termina em %%EOF; anexo vazio ou truncado nunca deve sair por e-mail. */
export function assertPdfBytes(bytes: Uint8Array) {
  const head = new TextDecoder().decode(bytes.subarray(0, 5));
  const tail = new TextDecoder().decode(bytes.subarray(Math.max(0, bytes.length - 12)));
  if (bytes.length < 1000 || head !== "%PDF-" || !tail.includes("%%EOF")) throw new Error(tr("PDF inválido ou vazio ({0} bytes); e-mail não enviado", [bytes.length]));
}

// O anexo vai em bytes (ArrayBuffer). Em texto base64, o Email Service tratou o conteúdo como texto,
// codificou de novo em quoted-printable e o PDF chegou ilegível. "base64" fica só para o diagnóstico.
export async function emailReport(env: Env, to: string[], from: string, model: ReportModel, bytes: Uint8Array, filename: string, panelUrl: string, encoding: "base64" | "binary" = "binary") {
  const mail = env.EMAIL;
  if (!mail) throw new Error(tr("binding EMAIL não configurado no wrangler.toml"));
  assertPdfBytes(bytes);
  const t = model.exec.totals, eff = model.exec.efficacy;
  const pct = (v: number | null) => (v === null ? "—" : `${v.toLocaleString(model.meta.lang === "en" ? "en-US" : "pt-BR")}%`);
  const lines: [string, string][] = [
    [tr("Período"), model.meta.periodLabel],
    [tr("Escopo"), model.meta.scope],
    [tr("Eventos analisados"), String(t.events.cur)],
    [tr("Mitigados pelo WAF"), String(t.mitigated.cur)],
    [tr("Suspeitos sem bloqueio"), `${t.escaped.cur} (${tr("{0} chegaram à aplicação", [t.reached.cur])})`],
    [tr("Eficácia da proteção automática"), pct(eff.pct)],
    ...model.exec.risks.slice(0, 3).map((f, i) => [tr("Risco {0}", [i + 1]), `${f.priority} · ${f.title}`] as [string, string]),
  ];
  const text = `${model.meta.title}\n\n${lines.map(([k, v]) => `${k}: ${v}`).join("\n")}\n\n${tr("O relatório completo segue em PDF, em anexo.")}${panelUrl ? `\n${panelUrl}` : ""}\n`;
  const html = `<div style="font-family:Arial,sans-serif;font-size:14px"><h3 style="margin:0 0 12px">${esc(model.meta.title)}</h3>`
    + `<table cellpadding="4">${lines.map(([k, v]) => `<tr><td style="color:#666">${esc(k)}</td><td>${esc(v)}</td></tr>`).join("")}</table>`
    + `<p>${esc(tr("O relatório completo segue em PDF, em anexo."))}</p>${panelUrl ? `<p><a href="${esc(panelUrl)}">${esc(tr("Abrir o painel"))}</a></p>` : ""}</div>`;
  // Cada envio recebe a sua própria cópia do anexo: nada é compartilhado entre chamadas.
  const att = () => [{ content: encoding === "binary" ? bytes.slice().buffer : b64(bytes), filename, type: "application/pdf", disposition: "attachment" as const }];
  const results = await Promise.allSettled(to.map((addr) =>
    mail.send({ to: addr, from: { email: from, name: tr("Painel WAF") }, subject: `[${tr("Painel WAF")}] ${model.meta.title} · ${model.meta.scope}`, text, html, attachments: att() })));
  const failed = results.filter((r) => r.status === "rejected") as PromiseRejectedResult[];
  if (failed.length === results.length) throw new Error(String(failed[0].reason?.message || failed[0].reason).slice(0, 160));
  if (failed.length) throw new Error(tr("{0} de {1} destinatários falharam", [failed.length, results.length]));
}

/** Primeiro dia útil do mês (segunda a sexta) como dia do mês, no fuso do relatório. */
function firstBusinessDay(year: number, month: number) {
  for (let d = 1; d <= 3; d++) { const w = new Date(Date.UTC(year, month, d)).getUTCDay(); if (w !== 0 && w !== 6) return d; }
  return 1;
}

/** Chamado pelo cron (janela de 20–29 min de cada hora). Envia o semanal na segunda e o mensal no 1º dia útil. */
export async function runScheduledReports(env: Env, scheduledTime: number, lang: Lang): Promise<string> {
  const cfg = await loadReportCfg(env);
  const to = cfg.to.length ? cfg.to : cfg.fallbackTo;
  if (!(cfg.weekly || cfg.monthly) || !to.length || !cfg.from || !env.EMAIL) return "off";
  const off = utcOffset(env);
  const local = new Date(scheduledTime + off * HOUR);
  if (local.getUTCHours() < cfg.hourLocal || local.getUTCHours() >= cfg.hourLocal + 5) return "fora da janela";
  const due: Kind[] = [];
  if (cfg.weekly && local.getUTCDay() === 1) due.push("weekly");
  if (cfg.monthly && local.getUTCDate() === firstBusinessDay(local.getUTCFullYear(), local.getUTCMonth())) due.push("monthly");
  const panelUrl = (await loadAlertCfg(env).catch(() => null))?.panelUrl ?? "";
  const out: string[] = [];
  for (const kind of due) {
    const per = resolvePeriod(env, { kind, mode: "closed" }, scheduledTime);
    const key = `report:${kind}:${per.from.slice(0, 10)}`;
    const done = await env.DB.prepare("SELECT 1 AS x FROM alert_log WHERE dedupe_key = ? AND result IN ('ok','enviando') LIMIT 1").bind(key).first().catch(() => null);
    if (done) { out.push(`${kind}: já enviado`); continue; }
    try {
      const r = await buildReportPdf(env, { kind, mode: "closed", zones: "all", allowed: null, lang });
      assertPdfBytes(r.bytes);
      const size = r.bytes.byteLength;
      // Marca o envio ANTES de enviar: se o registro não puder ser gravado, não envia (senão repetiria a cada hora da janela).
      const mark = await env.DB.prepare("INSERT INTO alert_log (at, type, dedupe_key, title, channels, result) VALUES (?,?,?,?,?,?)")
        .bind(new Date().toISOString(), "report", key, r.model.meta.title.slice(0, 200), "email", "enviando").run();
      const rowId = mark.meta.last_row_id;
      const copy = r.bytes.slice(); // o R2 e o e-mail trabalham em cópias separadas
      await persistReport(env, r.model, r.bytes, r.filename, "all", "sistema (agendado)").catch((e) => console.error("persistir relatório:", (e as Error).message));
      try {
        await emailReport(env, to, cfg.from, r.model, copy, r.filename, panelUrl);
        await env.DB.prepare("UPDATE alert_log SET channels = ?, result = ? WHERE id = ?").bind("email:ok", `ok · PDF ${size} bytes`, rowId).run().catch(() => {});
        out.push(`${kind}: enviado`);
      } catch (e) {
        await env.DB.prepare("UPDATE alert_log SET channels = ?, result = ? WHERE id = ?").bind(e instanceof QuotaError ? "adiado" : "email:erro", `erro: ${(e as Error).message}`.slice(0, 400), rowId).run().catch(() => {});
        throw e;
      }
    } catch (e) {
      const msg = (e as Error).message;
      out.push(`${kind}: ${msg}`);
    }
  }
  await pruneReports(env).catch((e) => console.error("limpeza de relatórios:", (e as Error).message));
  return out.join("; ") || "nada a enviar";
}
