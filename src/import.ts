// Importação de logs do SIEM (CSV do Sentinel) para zonas sem credencial da API.
// Os eventos entram na mesma tabela security_events, então todas as telas funcionam; o que depende da Cloudflare fica desligado.

import type { Env } from "./env";
import type { Principal } from "./authz";
import { audit } from "./write";
import { classify } from "./hunting";
import { getBudget, QuotaError } from "./usage";
import { tr } from "./i18n";
import { IMPORTED, dropImportCache } from "./imported";
import { mapRow, type MapOpts, type Rec } from "../shared/siemcsv";

const MAX_ROWS_PER_CALL = 500;
const DELETE_CHUNK = 1500;
const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });
const nowIso = () => new Date().toISOString();

// ---------------------------------------------------------------- zonas importadas

function newZoneId() {
  const b = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

const DOMAIN = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/;

export async function addImportZone(env: Env, who: Principal, input: { name?: unknown; note?: unknown }) {
  const name = String(input.name ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!DOMAIN.test(name)) throw bad(tr("Nome de domínio inválido."));
  const note = String(input.note ?? "").trim().slice(0, 300) || null;
  const dup = await env.DB.prepare("SELECT id, status FROM zones WHERE lower(name) = ?").bind(name).first<{ id: string; status: string | null }>();
  if (dup) {
    if (dup.status === IMPORTED) return { id: dup.id, name, created: false };
    throw bad(tr("O domínio {0} já existe no painel como zona da Cloudflare; não dá para importar por cima dele.", [name]), 409);
  }
  const id = newZoneId();
  await env.DB.batch([
    env.DB.prepare("INSERT INTO zones (id, name, status, plan, paused, account, synced_at) VALUES (?,?,?,?,0,?,?)")
      .bind(id, name, IMPORTED, "CSV", tr("Importado (CSV)"), nowIso()),
    env.DB.prepare("INSERT INTO import_zones (zone_id, name, note, created_at, created_by) VALUES (?,?,?,?,?)")
      .bind(id, name, note, nowIso(), who.email),
  ]);
  dropImportCache();
  await audit(env, who, id, "import.zone.add", name, null, { note }, "ok");
  return { id, name, created: true };
}

export async function renameImportZone(env: Env, who: Principal, zoneId: string, input: { name?: unknown; note?: unknown }) {
  const z = await env.DB.prepare("SELECT z.name, i.note FROM zones z JOIN import_zones i ON i.zone_id = z.id WHERE z.id = ?").bind(zoneId).first<{ name: string; note: string | null }>();
  if (!z) throw bad(tr("zona importada não encontrada"), 404);
  const name = input.name === undefined ? z.name : String(input.name).trim().toLowerCase().replace(/\.$/, "");
  if (!DOMAIN.test(name)) throw bad(tr("Nome de domínio inválido."));
  const note = input.note === undefined ? z.note : String(input.note).trim().slice(0, 300) || null;
  if (name !== z.name) {
    const dup = await env.DB.prepare("SELECT 1 FROM zones WHERE lower(name) = ? AND id <> ?").bind(name, zoneId).first();
    if (dup) throw bad(tr("O domínio {0} já existe no painel.", [name]), 409);
  }
  await env.DB.batch([
    env.DB.prepare("UPDATE zones SET name = ? WHERE id = ?").bind(name, zoneId),
    env.DB.prepare("UPDATE import_zones SET name = ?, note = ? WHERE zone_id = ?").bind(name, note, zoneId),
  ]);
  await audit(env, who, zoneId, "import.zone.update", name, { name: z.name, note: z.note }, { name, note }, "ok");
  return { ok: true };
}

// ---------------------------------------------------------------- consulta

export async function importOverview(env: Env, allowed: string[] | null) {
  const zones = (await env.DB.prepare(
    `SELECT i.zone_id, i.name, i.note, i.created_at, i.created_by,
            (SELECT COALESCE(SUM(rows_imported),0) FROM import_batches b WHERE b.zone_id = i.zone_id) AS events
       FROM import_zones i ORDER BY i.name`,
  ).all<any>()).results.filter((z) => !allowed || allowed.includes(z.zone_id));
  const ids = new Set(zones.map((z) => z.zone_id));
  const batches = (await env.DB.prepare(
    "SELECT id, zone_id, filename, rows_total, rows_imported, rows_duplicate, rows_skipped, period_from, period_to, tz_offset_min, status, created_at, created_by FROM import_batches ORDER BY id DESC LIMIT 500",
  ).all<any>()).results.filter((b) => ids.has(b.zone_id));
  return { zones, batches, retention_days: Number(env.RETENTION_DAYS) || 90 };
}

// ---------------------------------------------------------------- lotes

export async function startBatch(env: Env, who: Principal, input: { zone?: unknown; filename?: unknown; tzOffsetMin?: unknown }) {
  const tz = Number(input.tzOffsetMin);
  if (!Number.isFinite(tz) || tz < -840 || tz > 840) throw bad(tr("Fuso horário inválido."));
  const z = await addImportZone(env, who, { name: input.zone });
  const filename = String(input.filename ?? "").replace(/[\u0000-\u001f]/g, " ").slice(0, 200) || null;
  const r = await env.DB.prepare(
    "INSERT INTO import_batches (zone_id, filename, tz_offset_min, status, created_at, created_by) VALUES (?,?,?,?,?,?)",
  ).bind(z.id, filename, Math.round(tz), "open", nowIso(), who.email).run();
  return { batch_id: Number(r.meta.last_row_id), zone_id: z.id, zone: z.name };
}

const EVENT_SQL = `INSERT OR IGNORE INTO security_events (zone_id, datetime, ray_name, action, source, rule_id, ruleset_id,
  description, kind, match_index, client_ip, client_asn, client_asn_desc, country, host, method, path, query,
  user_agent, edge_status, origin_status, sample_interval, hunt_flags, mitre, hunt_match,
  attack_score, sqli_score, xss_score, rce_score, bot_score, ja4, ip_class, leaked_cred)
  VALUES (${Array(33).fill("?").join(",")})`;
// Só registra o evento no lote se a linha acima foi realmente inserida (changes() = 0 quando já existia).
const RAY_SQL = "INSERT OR IGNORE INTO import_rays (batch_id, ray_name, datetime) SELECT ?, ?, ? WHERE changes() > 0";

export async function addRows(env: Env, who: Principal, batchId: number, input: { rows?: unknown; includeNoAction?: unknown }) {
  const b = await env.DB.prepare("SELECT id, zone_id, tz_offset_min, status FROM import_batches WHERE id = ?").bind(batchId).first<{ id: number; zone_id: string; tz_offset_min: number; status: string }>();
  if (!b) throw bad(tr("lote não encontrado"), 404);
  if (b.status !== "open") throw bad(tr("Este lote já foi encerrado."), 409);
  if (!Array.isArray(input.rows)) throw bad(tr("linhas ausentes"));
  if (input.rows.length > MAX_ROWS_PER_CALL) throw bad(tr("Muitas linhas por envio (máximo {0}).", [MAX_ROWS_PER_CALL]), 413);

  const budget = await getBudget(env, env.DB);
  if (budget.ingest === "paused") {
    throw new QuotaError(tr("Gravação pausada: {0}% da cota diária de escrita do D1 usada. Tente de novo mais tarde.", [(budget.writePct * 100).toFixed(0)]));
  }

  const opts: MapOpts = { tzOffsetMin: b.tz_offset_min, includeNoAction: input.includeNoAction === true };
  const cutoff = new Date(Date.now() - (Number(env.RETENTION_DAYS) || 90) * 86400_000).toISOString();
  const seen = new Set<string>();
  let skipped = 0, old = 0;
  const stmts: D1PreparedStatement[] = [];
  const meta: { day: string }[] = [];
  let from: string | null = null, to: string | null = null;

  for (const raw of input.rows as Rec[]) {
    if (!raw || typeof raw !== "object") { skipped++; continue; }
    const rec: Rec = {};
    for (const [k, v] of Object.entries(raw)) if (typeof v === "string") rec[k] = v.slice(0, 4096);
    const r = mapRow(rec, opts);
    if (!r.ok) { skipped++; continue; }
    const e = r.ev;
    if (e.datetime < cutoff) { old++; continue; }
    const key = `${e.rayName}|${e.ruleId}|${e.source ?? ""}`;
    if (seen.has(key)) continue; // repetida dentro do mesmo envio: conta como duplicada
    seen.add(key);
    const c = classify(e.path, e.query, e.userAgent, {
      source: e.source, attack: e.attack, sqli: e.sqli, xss: e.xss, rce: e.rce, bot: e.bot, leaked: e.leaked, ipClass: e.ipClass, country: e.country,
    });
    stmts.push(env.DB.prepare(EVENT_SQL).bind(
      b.zone_id, e.datetime, e.rayName, e.action, e.source, e.ruleId, null, e.description, null, 0,
      e.clientIP, e.clientAsn, null, e.country, e.host, e.method, e.path, e.query, e.userAgent,
      e.edgeStatus, e.originStatus, 1, c.flags, c.techniques.join(",") || null, c.matches.join(",") || null,
      e.attack, e.sqli, e.xss, e.rce, e.bot, e.ja4, e.ipClass, e.leaked,
    ));
    stmts.push(env.DB.prepare(RAY_SQL).bind(b.id, e.rayName, e.datetime));
    meta.push({ day: e.datetime.slice(0, 10) });
    if (!from || e.datetime < from) from = e.datetime;
    if (!to || e.datetime > to) to = e.datetime;
  }

  let inserted = 0;
  const perDay = new Map<string, number>();
  const STEP = 250; // pares evento+ray por db.batch (limite prático de statements por lote)
  for (let i = 0; i < stmts.length; i += STEP) {
    const res = await env.DB.batch(stmts.slice(i, i + STEP));
    for (let j = 0; j < res.length; j += 2) {
      if ((res[j].meta.changes || 0) > 0) { inserted++; const d = meta[(i + j) / 2].day; perDay.set(d, (perDay.get(d) || 0) + 1); }
    }
  }
  const duplicate = input.rows.length - skipped - old - inserted; // já existiam ou repetidas no envio
  const tail: D1PreparedStatement[] = [
    env.DB.prepare(
      `UPDATE import_batches SET rows_total = rows_total + ?, rows_imported = rows_imported + ?, rows_duplicate = rows_duplicate + ?,
         rows_skipped = rows_skipped + ?, period_from = CASE WHEN ?5 IS NOT NULL AND (period_from IS NULL OR ?5 < period_from) THEN ?5 ELSE period_from END,
         period_to = CASE WHEN ?6 IS NOT NULL AND (period_to IS NULL OR ?6 > period_to) THEN ?6 ELSE period_to END WHERE id = ?7`,
    ).bind(input.rows.length, inserted, duplicate, skipped + old, from, to, b.id),
  ];
  for (const [day, n] of perDay) {
    tail.push(env.DB.prepare(
      "INSERT INTO ingest_daily (zone_id, day, events) VALUES (?,?,?) ON CONFLICT(zone_id, day) DO UPDATE SET events = events + excluded.events",
    ).bind(b.zone_id, day, n));
  }
  await env.DB.batch(tail);
  return { received: input.rows.length, inserted, duplicate, skipped, out_of_retention: old };
}

export async function finishBatch(env: Env, who: Principal, batchId: number) {
  const b = await env.DB.prepare("SELECT * FROM import_batches WHERE id = ?").bind(batchId).first<any>();
  if (!b) throw bad(tr("lote não encontrado"), 404);
  if (b.status === "open") await env.DB.prepare("UPDATE import_batches SET status = 'done' WHERE id = ?").bind(batchId).run();
  const z = await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(b.zone_id).first<{ name: string }>();
  await audit(env, who, b.zone_id, "import.batch.add", `${z?.name ?? b.zone_id} · ${b.filename ?? "CSV"}`, null,
    { rows: b.rows_total, imported: b.rows_imported, duplicate: b.rows_duplicate, skipped: b.rows_skipped, from: b.period_from, to: b.period_to }, "ok");
  return { ok: true };
}

/**
 * Remove os eventos de um lote, em etapas (o cliente repete até done = true).
 * Pares (datetime, ray) em import_rays apontam para linhas de security_events via índice (zone_id, datetime).
 */
export async function deleteBatchStep(env: Env, who: Principal, batchId: number) {
  const b = await env.DB.prepare("SELECT id, zone_id, filename, rows_imported, status FROM import_batches WHERE id = ?").bind(batchId).first<any>();
  if (!b) throw bad(tr("lote não encontrado"), 404);
  if (b.status !== "deleting") await env.DB.prepare("UPDATE import_batches SET status = 'deleting' WHERE id = ?").bind(batchId).run();
  const res = await env.DB.batch([
    env.DB.prepare(
      `DELETE FROM security_events WHERE zone_id = ?1 AND (datetime, ray_name) IN
         (SELECT datetime, ray_name FROM import_rays WHERE batch_id = ?2 ORDER BY ray_name LIMIT ?3)`,
    ).bind(b.zone_id, batchId, DELETE_CHUNK),
    env.DB.prepare(
      "DELETE FROM import_rays WHERE batch_id = ?1 AND ray_name IN (SELECT ray_name FROM import_rays WHERE batch_id = ?1 ORDER BY ray_name LIMIT ?2)",
    ).bind(batchId, DELETE_CHUNK),
  ]);
  const removed = res[0].meta.changes || 0;
  const left = (await env.DB.prepare("SELECT COUNT(*) AS n FROM import_rays WHERE batch_id = ?").bind(batchId).first<{ n: number }>())?.n ?? 0;
  if (left > 0) return { done: false, removed, remaining: left };
  await env.DB.prepare("DELETE FROM import_batches WHERE id = ?").bind(batchId).run();
  await audit(env, who, b.zone_id, "import.batch.delete", `${b.filename ?? "lote " + batchId}`, { events: b.rows_imported }, null, "ok");
  return { done: true, removed, remaining: 0 };
}

// ---------------------------------------------------------------- remover a zona importada (tudo)

// Reaproveitado por zonecleanup.ts para apagar zonas da Cloudflare sem acesso (não só as importadas).
export const ZONE_TABLES = [
  "zone_settings", "dns_records", "rulesets", "rules", "ip_access_rules", "sync_state", "ingest_daily", "config_hash", "ip_rule_expiry",
  "config_changes", "exposure_scan", "ct_names", "ct_state", "saved_queries", "ioc_hits", "approvals", "probe_results",
];
export const ZONE_DELETE_CHUNK = DELETE_CHUNK;

/**
 * Apaga a zona importada e tudo que tem o zone_id dela: eventos, lotes, incidentes (e anexos), relatórios (D1 e R2).
 * Etapas repetíveis: o cliente chama até done = true; a linha de zones sai por último, então uma falha no meio pode ser retomada.
 * O registro de auditoria e o de atividade ficam (são o histórico de quem fez o quê).
 */
export async function deleteImportZoneStep(env: Env, who: Principal, zoneId: string) {
  const z = await env.DB.prepare("SELECT z.name FROM zones z JOIN import_zones i ON i.zone_id = z.id WHERE z.id = ? AND z.status = ?").bind(zoneId, IMPORTED).first<{ name: string }>();
  if (!z) throw bad(tr("zona importada não encontrada"), 404);

  const res = await env.DB.batch([
    env.DB.prepare("DELETE FROM security_events WHERE rowid IN (SELECT rowid FROM security_events WHERE zone_id = ? LIMIT ?)").bind(zoneId, DELETE_CHUNK),
    env.DB.prepare("DELETE FROM import_rays WHERE batch_id IN (SELECT id FROM import_batches WHERE zone_id = ?1) AND ray_name IN (SELECT ray_name FROM import_rays WHERE batch_id IN (SELECT id FROM import_batches WHERE zone_id = ?1) LIMIT ?2)").bind(zoneId, DELETE_CHUNK),
  ]);
  const removed = (res[0].meta.changes || 0);
  const more = await env.DB.prepare("SELECT 1 AS x FROM security_events WHERE zone_id = ? LIMIT 1").bind(zoneId).first();
  const rays = await env.DB.prepare("SELECT 1 AS x FROM import_rays WHERE batch_id IN (SELECT id FROM import_batches WHERE zone_id = ?) LIMIT 1").bind(zoneId).first();
  if (more || rays) return { done: false, removed };

  // Arquivos no R2 (relatórios da zona e anexos) antes de apagar os metadados.
  const files = (await env.DB.prepare("SELECT r2_key FROM report_files WHERE zone_id = ?").bind(zoneId).all<{ r2_key: string }>()).results;
  if (env.REPORTS) for (const f of files) await env.REPORTS.delete(f.r2_key).catch(() => {});

  const inc = "(SELECT id FROM incidents WHERE zone_id = ?)";
  await env.DB.batch([
    env.DB.prepare(`DELETE FROM incident_activity WHERE incident_id IN ${inc}`).bind(zoneId),
    env.DB.prepare(`DELETE FROM evidence_verdicts WHERE incident_id IN ${inc}`).bind(zoneId),
    env.DB.prepare(`DELETE FROM playbook_progress WHERE incident_id IN ${inc}`).bind(zoneId),
    env.DB.prepare("DELETE FROM incidents WHERE zone_id = ?").bind(zoneId),
    env.DB.prepare("DELETE FROM report_files WHERE zone_id = ?").bind(zoneId),
    ...ZONE_TABLES.map((t) => env.DB.prepare(`DELETE FROM ${t} WHERE zone_id = ?`).bind(zoneId)),
    env.DB.prepare("DELETE FROM import_batches WHERE zone_id = ?").bind(zoneId),
    env.DB.prepare("DELETE FROM import_zones WHERE zone_id = ?").bind(zoneId),
    env.DB.prepare("DELETE FROM zones WHERE id = ? AND status = ?").bind(zoneId, IMPORTED),
  ]);
  dropImportCache();
  await audit(env, who, null, "import.zone.delete", z.name, { zone_id: zoneId, report_files: files.length }, null, "ok");
  return { done: true, removed };
}
