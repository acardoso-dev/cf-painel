// Remover do painel uma zona da Cloudflare que o token não consegue mais acessar (DNS, WAF, settings
// voltando 401/403), mesmo que /zones ainda a liste — a listagem usa uma permissão separada das demais.
// Apaga todos os dados locais da zona (igual à remoção de zona importada) e marca em zone_blocklist
// para a sincronização periódica não trazê-la de volta sozinha.

import type { Env } from "./env";
import { nowIso } from "./env";
import type { Principal } from "./authz";
import { audit } from "./write";
import { CfError, getOne } from "./cf";
import { IMPORTED } from "./imported";
import { ZONE_DELETE_CHUNK, ZONE_TABLES } from "./import";
import { tr } from "./i18n";

const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });

/** Zonas marcadas como sem acesso/removidas manualmente, para a tela de Saúde oferecer "permitir de novo". */
export async function listBlockedZones(env: Env) {
  return (await env.DB.prepare("SELECT zone_id, name, reason, blocked_at, blocked_by FROM zone_blocklist ORDER BY blocked_at DESC")
    .all<{ zone_id: string; name: string | null; reason: string | null; blocked_at: string; blocked_by: string | null }>()).results;
}

/** Tira a zona da blocklist: a próxima sincronização volta a trazê-la normalmente, se o token enxergar. */
export async function unblockZone(env: Env, who: Principal, zoneId: string) {
  const row = await env.DB.prepare("SELECT name FROM zone_blocklist WHERE zone_id = ?").bind(zoneId).first<{ name: string | null }>();
  if (!row) throw bad(tr("zona não está na lista de bloqueadas"), 404);
  await env.DB.prepare("DELETE FROM zone_blocklist WHERE zone_id = ?").bind(zoneId).run();
  await audit(env, who, null, "zone.unblock", row.name ?? zoneId, { zone_id: zoneId }, null, "ok");
  return { ok: true };
}

/**
 * Confirma na API, na hora, que o token realmente perdeu acesso. Se DNS, WAF e settings ainda respondem,
 * a zona está viva e protegida: apagar incidentes e evidências dela seria anti-forense. Só 401/403/404
 * contam como "sem acesso"; falha de rede ou 5xx não prova nada e também recusa.
 */
export async function assertAccessLost(env: Env, zoneId: string) {
  const probes = [`/zones/${zoneId}/dns_records?per_page=1`, `/zones/${zoneId}/rulesets`, `/zones/${zoneId}/settings/ssl`];
  let alive = 0;
  for (const p of probes) {
    try { await getOne(env, p); alive++; } catch (e) {
      const st = e instanceof CfError ? e.status : undefined;
      if (st !== 401 && st !== 403 && st !== 404) throw bad(tr("Não foi possível confirmar a perda de acesso à zona ({0}). Tente de novo.", [(e as Error).message]), 409);
    }
  }
  if (alive === probes.length) throw bad(tr("O token ainda acessa esta zona (DNS, WAF e configurações respondem). Remova o acesso na Cloudflare antes de apagar os dados."), 409);
}

/**
 * Apaga a zona e tudo que tem o zone_id dela (eventos, DNS, regras, incidentes e anexos, relatórios no
 * D1 e no R2) e bloqueia o id para a sincronização não trazê-la de volta. Repetível: o cliente chama até
 * done = true (a mesma mecânica da remoção de zona importada), a linha de zones sai por último.
 */
export async function purgeZoneStep(env: Env, who: Principal, zoneId: string) {
  const z = await env.DB.prepare("SELECT name, status FROM zones WHERE id = ?").bind(zoneId).first<{ name: string; status: string | null }>();
  if (z?.status === IMPORTED) throw bad(tr("Esta é uma zona importada (CSV); use a remoção de zona importada, não esta."));
  // Sem linha em zones (já sumiu de /zones, ou já foi apagada numa chamada anterior): segue pelo id mesmo,
  // só para varrer dados órfãos que tenham sobrado.
  const name = z?.name ?? zoneId;

  const res = await env.DB.batch([
    env.DB.prepare("DELETE FROM security_events WHERE rowid IN (SELECT rowid FROM security_events WHERE zone_id = ? LIMIT ?)")
      .bind(zoneId, ZONE_DELETE_CHUNK),
  ]);
  const removed = res[0].meta.changes || 0;
  const more = await env.DB.prepare("SELECT 1 AS x FROM security_events WHERE zone_id = ? LIMIT 1").bind(zoneId).first();
  if (more) return { done: false, removed };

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
    env.DB.prepare("DELETE FROM zones WHERE id = ?").bind(zoneId),
    env.DB.prepare(
      `INSERT INTO zone_blocklist (zone_id, name, reason, blocked_at, blocked_by) VALUES (?,?,?,?,?)
       ON CONFLICT(zone_id) DO UPDATE SET name=excluded.name, blocked_at=excluded.blocked_at, blocked_by=excluded.blocked_by`,
    ).bind(zoneId, name, tr("removida manualmente pelo analista (sem acesso via token)"), nowIso(), who.email),
  ]);
  await audit(env, who, null, "zone.purge", name, { zone_id: zoneId, report_files: files.length }, null, "ok");
  return { done: true, removed };
}
