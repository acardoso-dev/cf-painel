// Armazenamento no R2 (bucket privado) dos relatórios em PDF, anexos e logo.
// Nada é público: o Worker é o único que lê o bucket (binding REPORTS) e entrega os arquivos por rotas
// autenticadas pelo Access, com checagem de papel e de escopo de zona. Os metadados ficam no D1 (report_files).

import type { Env } from "./env";
import { tr } from "./i18n";

export type FileKind = "weekly" | "monthly" | "logo" | "artifact" | "evidence" | "incident";

export interface FileRow {
  id: string; zone_id: string; kind: FileKind; r2_key: string; filename: string; mime_type: string;
  size_bytes: number; sha256: string; parent_id: string | null; period_from: string | null; period_to: string | null;
  created_at: string; created_by: string;
}

export const storageReady = (env: Env) => !!env.REPORTS;

export function requireStorage(env: Env): R2Bucket {
  if (!env.REPORTS) throw Object.assign(new Error(tr("Armazenamento R2 não configurado (binding REPORTS no wrangler.toml).")), { status: 503 });
  return env.REPORTS;
}

export async function sha256Hex(bytes: ArrayBuffer | Uint8Array) {
  const d = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export const newId = () => crypto.randomUUID().replace(/-/g, "");
export const isId = (s: string) => /^[a-f0-9]{32}$/.test(s);

/** Escopo: quem tem escopo "all" vê tudo; escopo restrito só vê arquivos de zonas permitidas (nunca os "all"). */
export const visibleTo = (allowed: string[] | null, zoneId: string) => allowed === null || (zoneId !== "all" && allowed.includes(zoneId));

const safeSeg = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80);

export interface SaveOpts {
  id?: string; kind: FileKind; zoneId: string; key: string; filename: string; mime: string; bytes: Uint8Array;
  parentId?: string | null; from?: string | null; to?: string | null; by: string;
}

export async function saveFile(env: Env, o: SaveOpts): Promise<FileRow> {
  const bucket = requireStorage(env);
  const id = o.id ?? newId();
  const sha = await sha256Hex(o.bytes);
  await bucket.put(o.key, o.bytes, { httpMetadata: { contentType: o.mime }, customMetadata: { id, kind: o.kind, sha256: sha } });
  const row: FileRow = {
    id, zone_id: o.zoneId, kind: o.kind, r2_key: o.key, filename: o.filename, mime_type: o.mime, size_bytes: o.bytes.byteLength,
    sha256: sha, parent_id: o.parentId ?? null, period_from: o.from ?? null, period_to: o.to ?? null,
    created_at: new Date().toISOString(), created_by: o.by,
  };
  try {
    await env.DB.prepare("INSERT INTO report_files (id, zone_id, kind, r2_key, filename, mime_type, size_bytes, sha256, parent_id, period_from, period_to, created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)")
      .bind(row.id, row.zone_id, row.kind, row.r2_key, row.filename, row.mime_type, row.size_bytes, row.sha256, row.parent_id, row.period_from, row.period_to, row.created_at, row.created_by).run();
  } catch (e) {
    await bucket.delete(o.key).catch(() => {}); // sem metadado o objeto ficaria órfão
    throw e;
  }
  return row;
}

export async function getRow(env: Env, id: string): Promise<FileRow | null> {
  if (!isId(id)) return null;
  return env.DB.prepare("SELECT * FROM report_files WHERE id = ?").bind(id).first<FileRow>();
}

/** Lista relatórios (semanal/mensal) já filtrados pelo escopo do usuário. Cada relatório traz seus anexos. */
export async function listReports(env: Env, allowed: string[] | null, p: { kind?: string | null; zone?: string | null; limit?: number }) {
  const where = ["kind IN ('weekly','monthly')"]; const bind: unknown[] = [];
  if (p.kind === "weekly" || p.kind === "monthly") { where.push("kind = ?"); bind.push(p.kind); }
  if (p.zone) { where.push("zone_id = ?"); bind.push(p.zone); }
  if (allowed !== null) {
    if (!allowed.length) return [];
    where.push(`zone_id IN (${allowed.map(() => "?").join(",")})`); bind.push(...allowed);
  }
  const limit = Math.min(200, Math.max(1, p.limit ?? 50));
  const rows = (await env.DB.prepare(`SELECT * FROM report_files WHERE ${where.join(" AND ")} ORDER BY created_at DESC LIMIT ?`).bind(...bind, limit).all<FileRow>()).results;
  if (!rows.length) return [];
  const ids = rows.map((r) => r.id);
  const arts = (await env.DB.prepare(`SELECT * FROM report_files WHERE kind = 'artifact' AND parent_id IN (${ids.map(() => "?").join(",")})`).bind(...ids).all<FileRow>()).results;
  const names = new Map((await env.DB.prepare("SELECT id, name FROM zones").all<{ id: string; name: string }>().catch(() => ({ results: [] as { id: string; name: string }[] }))).results.map((z) => [z.id, z.name]));
  return rows.map((r) => ({
    id: r.id, kind: r.kind, zone_id: r.zone_id, zone: r.zone_id === "all" ? null : names.get(r.zone_id) ?? r.zone_id,
    filename: r.filename, size_bytes: r.size_bytes, sha256: r.sha256, period_from: r.period_from, period_to: r.period_to,
    created_at: r.created_at, created_by: r.created_by,
    artifacts: arts.filter((a) => a.parent_id === r.id).map((a) => ({ id: a.id, filename: a.filename, size_bytes: a.size_bytes, mime_type: a.mime_type })),
  }));
}

/** Resposta em stream com cabeçalhos de segurança. O objeto nunca tem URL pública. */
export async function streamFile(env: Env, row: FileRow, inline = false): Promise<Response> {
  const obj = await requireStorage(env).get(row.r2_key);
  if (!obj) return new Response(JSON.stringify({ error: tr("Arquivo não encontrado no armazenamento.") }), { status: 404, headers: { "Content-Type": "application/json" } });
  return new Response(obj.body, {
    headers: {
      "Content-Type": row.mime_type,
      "Content-Length": String(obj.size),
      "Content-Disposition": `${inline ? "inline" : "attachment"}; filename="${safeSeg(row.filename)}"`,
      "X-Content-Type-Options": "nosniff",
      "Cache-Control": "private, no-store",
      ETag: `"${row.sha256}"`,
    },
  });
}

export async function deleteFile(env: Env, row: FileRow) {
  const bucket = requireStorage(env);
  const kids = (await env.DB.prepare("SELECT id, r2_key FROM report_files WHERE parent_id = ?").bind(row.id).all<{ id: string; r2_key: string }>()).results;
  for (const k of kids) await bucket.delete(k.r2_key);
  await bucket.delete(row.r2_key);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM report_files WHERE parent_id = ?").bind(row.id),
    env.DB.prepare("DELETE FROM report_files WHERE id = ?").bind(row.id),
  ]);
}

/** Apaga relatórios (e anexos) mais antigos que REPORT_RETENTION_DAYS (padrão 365). Chamado pelo cron. */
export async function pruneReports(env: Env): Promise<number> {
  if (!env.REPORTS) return 0;
  const days = Math.min(3650, Math.max(7, Number(env.REPORT_RETENTION_DAYS) || 365));
  const cutoff = new Date(Date.now() - days * 86_400_000).toISOString();
  const old = (await env.DB.prepare("SELECT * FROM report_files WHERE kind IN ('weekly','monthly') AND created_at < ? LIMIT 20").bind(cutoff).all<FileRow>()).results;
  for (const r of old) await deleteFile(env, r);
  return old.length;
}

/** Trilha de acesso (download, exclusão). Fica na auditoria sem disparar alerta e sem contar no limite de alterações. */
export async function auditAccess(env: Env, actor: string, action: string, row: Pick<FileRow, "id" | "zone_id" | "filename" | "kind">, result = "ok") {
  try {
    await env.DB.prepare("INSERT INTO audit_log (at, actor, zone_id, action, target, before, after, result, incident_id) VALUES (?,?,?,?,?,?,?,?,NULL)")
      .bind(new Date().toISOString(), actor, row.zone_id === "all" ? null : row.zone_id, action, `${row.kind}:${row.id}`.slice(0, 500), null, JSON.stringify({ filename: row.filename }), result.slice(0, 1000)).run();
  } catch (e) { console.error("auditoria de acesso:", (e as Error).message); }
}

export const reportKey = (kind: "weekly" | "monthly", zone: string, from: string, id: string) =>
  `reports/${kind}/${safeSeg(zone)}/${kind === "weekly" ? from.slice(0, 10) : from.slice(0, 7)}_${id}.pdf`;
export const artifactKey = (reportId: string, name: string) => `artifacts/${reportId}/${safeSeg(name)}`;
export const logoKey = (hash: string, ext: string) => `branding/logo_${hash.slice(0, 16)}.${ext}`;
