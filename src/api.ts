// Rotas /api/* do painel. Tudo lido do D1 e sempre filtrado por zone_id.

import { localize } from "./i18n";
import { intelIp, intelAsn } from "./intel";
import type { Env } from "./env";
import { allowedZoneIds, cacheScope, canSeeZone, Forbidden, manualRateLimit, requireAnalyst, type Principal } from "./authz";
import { syncAllConfig, syncAllEvents, syncOneZone } from "./sync";
import { targetsReport } from "./targets";
import { zoneCoverage } from "./coverage";
import { actionsReport, healthReport, huntingReport, ipReport, trafficReport } from "./api-hunting";
import { QueryError, deleteSaved, explore, exploreCsv, exploreOpts, listSaved, saveQuery, schemaInfo } from "./explorer";
import { getBudget, guardReport, withCache } from "./usage";
import { advancedReport } from "./advanced";
import { listConfig, resetConfig, saveConfig } from "./config";
import { tokenInfo } from "./cf";
import { cleanAsn, cleanIp, geoReport, graphReport, timelineReport } from "./api-viz";
import { computePosture } from "./posture";
import { exposureView, scanZone } from "./exposure";
import { authAbuseReport, nocSnapshot } from "./noc";
import { fetchAudit } from "./cfaudit";
import { alertsView, saveAlertCfg, testAlert } from "./alerts";
import { reputationFor } from "./reputation";
import { auditLog, bulkIpRules, createIpRule, createWafRule, previewWafRule, deleteIpRule, deleteWafRule, updateDns, updateSetting, updateWafRule, writeCatalog } from "./write";
import { correlateAll, incidentAiPrompt, incidentDetail, listIncidents, sankeyReport, setVerdict, updateIncident } from "./incidents";
import { addIocs, deleteIoc, listIocs, mitreHeatmap, mitreTechniqueEvents, navigatorLayer, parseIocText, playbook, retroHunt, simulateImpact, socMetrics, togglePlaybookStep } from "./soc";
import { syncThreatFeeds, threatFeedsStatus } from "./community-feed";
import { addTrusted, deleteTrusted, importTrusted, listTrusted, trustedCsv, updateTrusted } from "./trusted";
import { activityCsv, activityRows, activityUsers, logActivity } from "./activity";
import { aiUsage } from "./aiguard";
import { decodeAll } from "./decoder";
import { accessLogins, aiChat, aiSummary, anomalies, baselineAnomalies, pageShield, probeHistory, runProbes, wafCoverage } from "./detect";
import { buildIncidentPdf, listIncidentFiles, snapshotEvidence } from "./respond";
import { tr, getLang } from "./i18n";
import { isImportedZone } from "./imported";
import { addImportZone, addRows, deleteBatchStep, deleteImportZoneStep, finishBatch, importOverview, renameImportZone, startBatch } from "./import";
import { volumeReport } from "./volume";
import { dnsQueries, mailAuthReport, turnstileReport } from "./extras";
import { clampInt, toCsv } from "../shared/util";
import { assertPdfBytes, buildReportModel, buildReportPdf, emailReport, loadReportCfg, persistReport, reportRateLimit, reportsView, saveReportCfg } from "./reports";
import { brandingView, logoRow, MAX_LOGO_BYTES, removeLogo, setFont, uploadLogo } from "./branding";
import { auditAccess, deleteFile, getRow, listReports, requireStorage, storageReady, streamFile, visibleTo } from "./storage";
import { renewIdle, sessionStatus, touchOrThrow, SessionExpired } from "./session";

// TTL do cache de respostas (s). A coleta roda a cada 10 min, então 5 min não esconde nada relevante.
const TTL = { report: 300, list: 60, live: 300 };

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });


async function zoneExists(env: Env, zoneId: string) {
  return !!(await env.DB.prepare("SELECT 1 FROM zones WHERE id = ?").bind(zoneId).first());
}

/** Monta WHERE de eventos a partir dos filtros da querystring (sempre parametrizado). */
function eventFilter(zoneId: string, p: URLSearchParams) {
  const where: string[] = ["e.zone_id = ?"];
  const args: unknown[] = [zoneId];

  const from = p.get("from");
  const to = p.get("to");
  if (from && !isNaN(Date.parse(from))) { where.push("e.datetime >= ?"); args.push(new Date(from).toISOString()); }
  else {
    const hours = clampInt(p.get("hours"), 24, 1, 24 * 365);
    where.push("e.datetime >= ?"); args.push(new Date(Date.now() - hours * 3600_000).toISOString());
  }
  if (to && !isNaN(Date.parse(to))) { where.push("e.datetime <= ?"); args.push(new Date(to).toISOString()); }

  const eq: Record<string, string> = {
    action: "e.action", source: "e.source", ip: "e.client_ip", country: "e.country",
    host: "e.host", rule: "e.rule_id", asn: "e.client_asn", method: "e.method",
  };
  for (const [k, col] of Object.entries(eq)) {
    const v = p.get(k);
    if (!v) continue;
    // Vários valores separados por vírgula = qualquer um deles (filtros de seleção múltipla da interface).
    const vs = v.split(",").map((x) => x.trim()).filter(Boolean).slice(0, 50);
    if (vs.length > 1) { where.push(`${col} IN (${vs.map(() => "?").join(",")})`); args.push(...vs); }
    else if (vs.length === 1) { where.push(`${col} = ?`); args.push(vs[0]); }
  }
  const path = p.get("path");
  if (path) { where.push("e.path LIKE ?"); args.push(`%${path}%`); }
  const q = p.get("q");
  if (q) {
    where.push("(e.path LIKE ? OR e.query LIKE ? OR e.user_agent LIKE ? OR e.client_ip LIKE ? OR e.ray_name = ? OR e.description LIKE ? OR e.host LIKE ?)");
    args.push(`%${q}%`, `%${q}%`, `%${q}%`, `%${q}%`, q, `%${q}%`, `%${q}%`);
  }
  return { sql: where.join(" AND "), args };
}

export async function handleApi(req: Request, env: Env, ctx: ExecutionContext, who: Principal): Promise<Response> {
  const path = new URL(req.url).pathname;
  // Sessão (8h) e ociosidade (30min): /me e /session/renew passam sempre, para o painel conseguir
  // mostrar o status e permitir confirmar presença mesmo depois de expirado.
  if (path !== "/api/me" && path !== "/api/session/renew") {
    try { await touchOrThrow(env, who); } catch (e) {
      if (e instanceof SessionExpired) return json({ error: e.message, code: e.code }, 401);
      throw e;
    }
  }
  const ttl = /^\/api\/(incidents|config|audit|write|alerts|cf-audit|intel|reports|settings|artifacts|trusted|activity|soc|import|search|reputation)/.test(path) || path.includes("/write/") || path.includes("/explore/saved") ? 0
    : /\/(summary|hunting|targets|executive|actions|sankey|advanced|events\.csv|explore|explore\.csv|posture|noc|volume|dns-queries|turnstile|mail-auth|auth-abuse|timeline|graph|geo)$/.test(path) || path.startsWith("/api/ip/") ? TTL.report
    : path.endsWith("/traffic") ? TTL.live
    : path === "/api/me" || req.method !== "GET" ? 0 : TTL.list;
  const res = !ttl ? await localize(await route(req, env, ctx, who))
    : await withCache(req, ctx, ttl, env.METER, async () => localize(await route(req, env, ctx, who)), cacheScope(who));
  logActivity(env, ctx, who, req, res); // depois do cache: respostas em cache também contam
  return res;
}

async function route(req: Request, env: Env, ctx: ExecutionContext, who: Principal): Promise<Response> {
  const url = new URL(req.url);
  const parts = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean);
  const db = env.DB;
  const allowed = await allowedZoneIds(env, who);
  const allZones = allowed === null;

  // GET /api/me
  if (parts[0] === "me") return json({ email: who.email, role: who.role, scope: allZones ? "all" : "restricted", session: await sessionStatus(env, who) });

  // POST /api/session/renew — confirma presença após ociosidade (não funciona se as 8h já passaram).
  if (parts[0] === "session" && parts[1] === "renew" && req.method === "POST") {
    try { return json({ ok: true, session: await renewIdle(env, who) }); } catch (e) {
      if (e instanceof SessionExpired) return json({ error: e.message, code: e.code }, 401);
      throw e;
    }
  }

  // GET /api/reputation?ips=a,b,c — Tor e categoria do ASN (nuvem/VPN) de até 50 IPs, sem chamar API externa paga.
  if (parts[0] === "reputation" && parts.length === 1) {
    const ips = (url.searchParams.get("ips") ?? "").split(",").filter((x) => /^[0-9a-fA-F:.]{3,45}$/.test(x.trim()));
    return json({ items: await reputationFor(env, ips) });
  }

  // GET /api/search?q=&hours= — busca global: IP, ASN, caminho, host, regra, Ray ID, user-agent ou país em todas as zonas visíveis.
  if (parts[0] === "search" && parts.length === 1) {
    const q = (url.searchParams.get("q") ?? "").trim().slice(0, 120);
    if (q.length < 2) return json({ q, zones: [], events: [], incidents: [], rules: [], dns: [], trusted: [], total: 0 });
    const hours = clampInt(url.searchParams.get("hours"), 168, 1, 24 * 365);
    const since = new Date(Date.now() - hours * 3600_000).toISOString();
    const like = `%${q.replace(/[\\%_]/g, (c) => "\\" + c)}%`;
    const asn = /^(as)?\d{1,10}$/i.test(q) ? q.replace(/^as/i, "") : null;
    const isIp = /^[0-9a-f:.]+$/i.test(q) && /[.:]/.test(q);
    const conds: string[] = [], args: (string | number)[] = [];
    if (isIp) { conds.push("e.client_ip = ?", "e.client_ip LIKE ? ESCAPE '\\'"); args.push(q, like); }
    if (asn) { conds.push("e.client_asn = ?"); args.push(asn); }
    if (!isIp) {
      for (const c of ["e.path", "e.query", "e.host", "e.user_agent", "e.description", "e.client_asn_desc"]) { conds.push(`${c} LIKE ? ESCAPE '\\'`); args.push(like); }
      conds.push("e.ray_name = ?", "e.rule_id = ?"); args.push(q, q);
      if (/^[a-z]{2}$/i.test(q)) { conds.push("e.country = ?"); args.push(q.toUpperCase()); }
    }
    // B4: zona entra na cláusula WHERE (não só no filtro pós-consulta) para que um usuário com escopo
    // restrito nunca force uma varredura completa das zonas que ele não pode ver.
    const zoneCond = allowed === null ? "" : allowed.length ? ` AND e.zone_id IN (${allowed.map(() => "?").join(",")})` : " AND 0";
    const zoneArgs = allowed === null ? [] : allowed;
    const where = `e.datetime >= ? AND (${conds.join(" OR ")})${zoneCond}`;
    await guardReport(env, db, allowed, hours, 2); // mesma cota de leitura do D1 usada pelos outros relatórios.
    const [byZone, recent, incs, rulesQ, dnsQ, trustedQ] = await db.batch([
      db.prepare(`SELECT e.zone_id, COUNT(*) AS n, COUNT(DISTINCT e.client_ip) AS ips, MAX(e.datetime) AS last_ts,
                         SUM(CASE WHEN e.action IN ('block','managed_challenge','challenge','js_challenge') THEN 1 ELSE 0 END) AS blocked
                    FROM security_events e WHERE ${where} GROUP BY e.zone_id ORDER BY n DESC`).bind(since, ...args, ...zoneArgs),
      db.prepare(`SELECT e.zone_id, e.datetime, e.action, e.source, e.client_ip, e.client_asn, e.country, e.host, e.method, e.path, e.description, e.ray_name
                    FROM security_events e WHERE ${where} ORDER BY e.datetime DESC LIMIT 60`).bind(since, ...args, ...zoneArgs),
      db.prepare(`SELECT i.id, i.zone_id, i.title, i.severity, i.status, i.last_seen FROM incidents i
                   WHERE (i.title LIKE ? ESCAPE '\\' OR i.corr_key LIKE ? ESCAPE '\\') ORDER BY i.last_seen DESC LIMIT 15`).bind(like, like),
      // Configuração coletada: regras do WAF, DNS e lista de confiáveis (o que o termo "toca" além dos eventos).
      db.prepare(`SELECT r.zone_id, r.id, r.description, r.action, r.enabled, substr(r.expression, 1, 160) AS expression FROM rules r
                   WHERE r.description LIKE ? ESCAPE '\\' OR r.expression LIKE ? ESCAPE '\\' OR r.id = ? LIMIT 15`).bind(like, like, q),
      db.prepare(`SELECT d.zone_id, d.type, d.name, d.content, d.proxied FROM dns_records d
                   WHERE d.name LIKE ? ESCAPE '\\' OR d.content LIKE ? ESCAPE '\\' OR d.comment LIKE ? ESCAPE '\\' LIMIT 15`).bind(like, like, like),
      db.prepare(`SELECT t.id, t.type, t.value, t.category, t.name, t.owner FROM trusted t
                   WHERE t.value LIKE ? ESCAPE '\\' OR t.name LIKE ? ESCAPE '\\' OR t.owner LIKE ? ESCAPE '\\' LIMIT 10`).bind(like, like, like),
    ]);
    const names = new Map((await db.prepare("SELECT id, name, status FROM zones").all<{ id: string; name: string; status: string }>()).results.map((z) => [z.id, z]));
    const ok = (r: { zone_id: string }) => canSeeZone(allowed, r.zone_id) && names.has(r.zone_id);
    const zones = (byZone.results as { zone_id: string; n: number; ips: number; last_ts: string; blocked: number }[]).filter(ok)
      .map((r) => ({ ...r, zone: names.get(r.zone_id)!.name, imported: names.get(r.zone_id)!.status === "imported" }));
    const events = (recent.results as { zone_id: string }[]).filter(ok).slice(0, 30).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name }));
    const incidents = (incs.results as { zone_id: string }[]).filter(ok).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name }));
    const rules = (rulesQ.results as { zone_id: string }[]).filter(ok).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name }));
    const dns = (dnsQ.results as { zone_id: string }[]).filter(ok).map((r) => ({ ...r, zone: names.get(r.zone_id)!.name }));
    const trusted = allowed === null ? trustedQ.results : []; // a lista de confiáveis é global: só quem vê todas as zonas
    return json({ q, hours, zones, events, incidents, rules, dns, trusted, total: zones.reduce((a, z) => a + z.n, 0) });
  }

  // GET /api/zones
  if (parts[0] === "zones" && parts.length === 1) {
    const r = await db.prepare(
      `SELECT z.*, se.last_ts AS events_last_ts, se.last_run AS events_last_run, se.last_error AS events_error,
              sc.last_run AS config_last_run, sc.last_error AS config_error,
              (SELECT COUNT(*) FROM security_events e WHERE e.zone_id = z.id AND e.datetime >= ?) AS events_24h
         FROM zones z
         LEFT JOIN sync_state se ON se.zone_id = z.id AND se.kind = 'events'
         LEFT JOIN sync_state sc ON sc.zone_id = z.id AND sc.kind = 'config'
        ORDER BY z.name`,
    ).bind(new Date(Date.now() - 86400_000).toISOString()).all<{ id: string }>();
    return json(r.results.filter((z) => canSeeZone(allowed, z.id)));
  }

  // POST /api/sync  (todas as zonas)  |  POST /api/zones/:id/sync
  if (req.method === "POST" && parts[0] === "sync") {
    requireAnalyst(who);
    if (!allZones) throw new Forbidden(tr("Sincronização geral exige acesso a todas as zonas; sincronize a zona selecionada."));
    await manualRateLimit(env, who);
    // Executa dentro desta requisição (e do orçamento dela) para o consumo ser medido corretamente.
    const b = await getBudget(env, env.DB);
    const cfg = await syncAllConfig(env, b);
    const ev = await syncAllEvents(env, b);
    const deferred = [...Object.values(cfg), ...Object.values(ev.results)].filter((v) => String(v).startsWith("adiado")).length;
    return json({
      ok: true,
      message: ev.paused
        ? tr("Configuração atualizada. Eventos pausados: cota diária de escrita do D1 perto do limite.")
        : deferred ? tr("Sincronizado parcialmente; {0} item(ns) ficam para a próxima coleta automática (limite por execução do plano gratuito).", [deferred])
        : tr("Sincronização concluída."),
    }, 200);
  }

  // Incidentes
  if (parts[0] === "incidents" || parts[0] === "incidents.csv") {
    const readBody = async () => {
      const t = await req.text();
      if (t.length > 20_000) throw Object.assign(new Error("corpo grande demais"), { status: 413 });
      try { return JSON.parse(t || "{}"); } catch { return {}; }
    };
    if (parts[0] === "incidents.csv" && req.method === "GET") {
      const rows = (await listIncidents(env, url.searchParams)).filter((r: { zone_id: string }) => canSeeZone(allowed, r.zone_id));
      const cols = ["id", "zone_name", "kind", "title", "severity", "status", "classification", "assigned_to", "first_seen", "last_seen", "events", "not_mitigated", "exposed"] as const;
      const body = toCsv(cols, rows.map((r: any) => ({ ...r, ips: undefined, hosts: undefined, techniques: Array.isArray(r.techniques) ? r.techniques.join(";") : r.techniques })));
      return new Response(body, { headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": 'attachment; filename="incidentes.csv"', "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" } });
    }
    if (parts.length === 1 && req.method === "GET") {
      const rows = await listIncidents(env, url.searchParams);
      return json(rows.filter((r: { zone_id: string }) => canSeeZone(allowed, r.zone_id)));
    }
    if (parts[1] === "correlate" && req.method === "POST") {
      requireAnalyst(who);
      if (!allZones) throw new Forbidden(tr("Correlação manual exige acesso a todas as zonas."));
      await manualRateLimit(env, who);
      return json({ ok: true, result: await correlateAll(env, env.METER) });
    }
    if (parts[1] === "bulk" && req.method === "PATCH") {
      requireAnalyst(who);
      const b = await readBody();
      const ids = [...new Set((Array.isArray(b.ids) ? b.ids : []).map((x: unknown) => Number(x)).filter((n: number) => Number.isInteger(n) && n > 0))] as number[];
      if (!ids.length) return json({ error: tr("informe ao menos um incidente") }, 400);
      if (ids.length > 100) return json({ error: tr("no máximo 100 incidentes por vez") }, 400);
      const patchBody: Record<string, unknown> = {};
      if (b.status !== undefined) patchBody.status = b.status;
      if (b.classification !== undefined) patchBody.classification = b.classification;
      if (!Object.keys(patchBody).length) return json({ error: tr("nada para alterar") }, 400);
      let changed = 0; const denied: number[] = [];
      for (const iid of ids) {
        const o = await db.prepare("SELECT zone_id FROM incidents WHERE id = ?").bind(iid).first<{ zone_id: string }>();
        if (!o || !canSeeZone(allowed, o.zone_id)) { denied.push(iid); continue; }
        const r = await updateIncident(env, iid, who.email, patchBody);
        const rb = await r.clone().json().catch(() => null) as { changed?: boolean } | null;
        if (rb?.changed) changed++;
      }
      return json({ ok: true, changed, denied, total: ids.length });
    }
    const id = Number(parts[1]);
    if (!Number.isInteger(id) || id <= 0) return json({ error: tr("id inválido") }, 400);
    const owner = await db.prepare("SELECT zone_id FROM incidents WHERE id = ?").bind(id).first<{ zone_id: string }>();
    if (!owner || !canSeeZone(allowed, owner.zone_id)) return json({ error: tr("incidente não encontrado") }, 404);
    if (parts.length === 2 && req.method === "GET") {
      const d = await incidentDetail(env, id);
      return d ? json(d) : json({ error: tr("incidente não encontrado") }, 404);
    }
    if (req.method !== "GET") requireAnalyst(who);
    if (parts.length === 2 && req.method === "PATCH") return updateIncident(env, id, who.email, await readBody());
    if (parts[2] === "files" && req.method === "GET") return json({ items: await listIncidentFiles(env, id) });
    if (parts[2] === "evidence" && req.method === "POST") { requireStorage(env); const f = await snapshotEvidence(env, id, who.email); await auditAccess(env, who.email, "report.generate", f); return json({ ok: true, file: f }); }
    if (parts[2] === "report" && req.method === "POST") { requireStorage(env); const { file: f, ai } = await buildIncidentPdf(env, id, who.email); await auditAccess(env, who.email, "report.generate", f); return json({ ok: true, file: f, ai }); }
    if (parts[2] === "verdict" && req.method === "POST") return setVerdict(env, id, who.email, await readBody());
    return json({ error: tr("rota não encontrada") }, 404);
  }

  // Configurações do painel (menu global) e auditoria
  const readJson = async () => {
    const t = await req.text();
    if (t.length > 25_000) throw Object.assign(new Error("corpo grande demais"), { status: 413 });
    try { return JSON.parse(t || "{}"); } catch { throw Object.assign(new Error(tr("JSON inválido")), { status: 400 }); }
  };
  // SOC: IOCs, MITRE, simulação, métricas, playbooks e decodificador
  if (parts[0] === "soc") {
    const sub = parts[1];
    const days = clampInt(url.searchParams.get("days"), 7, 1, 90);
    if (sub === "decode" && req.method === "POST") return json(decodeAll(String((await readJson()).input || "")));
    if (sub === "mitre" && req.method === "GET" && !parts[2]) return json(await mitreHeatmap(env, allowed, days));
    if (sub === "mitre" && parts[2] === "technique" && req.method === "GET") {
      const tid = String(url.searchParams.get("id") || "");
      return json(await mitreTechniqueEvents(env, allowed, days, tid));
    }
    if (sub === "mitre.layer" && req.method === "GET") {
      return new Response(JSON.stringify(await navigatorLayer(env, allowed, days)), { headers: { "Content-Type": "application/json", "Content-Disposition": 'attachment; filename="waf-attack-layer.json"', "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });
    }
    if (sub === "metrics" && req.method === "GET") return json(await socMetrics(env, allowed, days));
    requireAnalyst(who);
    if (sub === "simulate" && req.method === "POST") { const b = await readJson(); return json(await simulateImpact(env, allowed, String(b.zone_id || ""), b)); }
    if (sub === "iocs") {
      if (!allZones) throw new Forbidden(tr("A watchlist de IOCs é global: exige acesso a todas as zonas."));
      if (req.method === "GET") return json({ items: await listIocs(env), feeds: await threatFeedsStatus(env) });
      if (req.method === "POST" && parts[2] === "import") { const b = await readJson(); return json(await addIocs(env, who.email, parseIocText(String(b.text || "")), /stix|pattern/.test(String(b.text || "")) ? "stix" : "csv")); }
      if (req.method === "POST" && parts[2] === "hunt") { await manualRateLimit(env, who); return json(await retroHunt(env, allowed)); }
      // Spamhaus pede no máximo 1 download automático/hora: 60 min de rate-limit mesmo no botão manual.
      if (req.method === "POST" && parts[2] === "sync-feeds") { await manualRateLimit(env, who, 60, "manual-feeds"); return json(await syncThreatFeeds(env)); }
      if (req.method === "POST") { const b = await readJson(); return json(await addIocs(env, who.email, [{ type: String(b.type), value: String(b.value), note: b.note }], "manual")); }
      if (req.method === "DELETE" && Number(parts[2]) > 0) { await deleteIoc(env, Number(parts[2])); return json({ ok: true }); }
    }
    if (sub === "waf-coverage" && req.method === "GET") return json(await wafCoverage(env, allowed));
    if (sub === "pageshield" && req.method === "GET") return json(await pageShield(env, allowed, String(url.searchParams.get("zone_id") || "")));
    if (sub === "access" && req.method === "GET") return json(await accessLogins(env, allowed));
    if (sub === "anomalies" && req.method === "GET") return json(await anomalies(env, allowed));
    if (sub === "baseline" && req.method === "GET") return json(await baselineAnomalies(env, allowed));
    if (sub === "probe" && req.method === "GET") return json(await probeHistory(env, allowed, String(url.searchParams.get("zone_id") || "")));
    if (sub === "probe" && req.method === "POST") { return json(await runProbes(env, allowed, String((await readJson()).zone_id || ""), who.email)); }
    if (sub === "ai.usage" && req.method === "GET") return json(await aiUsage(env, who.email));
    if (sub === "ai" && req.method === "POST") {
      const id = Number((await readJson()).incident_id);
      const o = await db.prepare("SELECT zone_id FROM incidents WHERE id = ?").bind(id).first<{ zone_id: string }>();
      if (!o || !canSeeZone(allowed, o.zone_id)) return json({ error: tr("incidente não encontrado") }, 404);
      const d = await incidentDetail(env, id);
      return json(await aiSummary(env, incidentAiPrompt(d), who.email));
    }
    if (sub === "chat" && req.method === "POST") {
      const b = await readJson();
      const id = Number(b.incident_id);
      const o = await db.prepare("SELECT zone_id FROM incidents WHERE id = ?").bind(id).first<{ zone_id: string }>();
      if (!o || !canSeeZone(allowed, o.zone_id)) return json({ error: tr("incidente não encontrado") }, 404);
      const history = (Array.isArray(b.messages) ? b.messages : []).slice(-20)
        .map((m: any) => ({ role: m.role === "assistant" ? "assistant" : "user", text: String(m.text || "") }));
      const d = await incidentDetail(env, id);
      return json(await aiChat(env, incidentAiPrompt(d), history, who.email));
    }
    if (sub === "playbook" && Number(parts[2]) > 0) {
      const id = Number(parts[2]);
      const o = await db.prepare("SELECT zone_id FROM incidents WHERE id = ?").bind(id).first<{ zone_id: string }>();
      if (!o || !canSeeZone(allowed, o.zone_id)) return json({ error: tr("incidente não encontrado") }, 404);
      if (req.method === "GET") return json(await playbook(env, id));
      if (req.method === "POST") { const b = await readJson(); return json(await togglePlaybookStep(env, who.email, id, String(b.step || ""), !!b.done)); }
    }
    return json({ error: tr("rota não encontrada") }, 404);
  }
  if (parts[0] === "config") {
    requireAnalyst(who);
    if (parts.length === 1 && req.method === "GET") {
      return json({ items: await listConfig(env, env.RAW_ENV ?? env), write: writeCatalog(env), me: { email: who.email, scope: allZones ? "all" : "restricted" } });
    }
    if (parts.length === 2 && req.method === "PUT") return json(await saveConfig(env, who, parts[1], (await readJson()).value));
    if (parts.length === 2 && req.method === "DELETE") return json(await resetConfig(env, who, parts[1]));
    return json({ error: tr("rota não encontrada") }, 404);
  }
  // Importação de logs do SIEM (CSV): /api/import/...
  if (parts[0] === "import") {
    if (req.method === "GET" && !parts[1]) { requireAnalyst(who); return json(await importOverview(env, allowed)); }
    requireAnalyst(who);
    if (!allZones) throw new Forbidden(tr("A importação de CSV exige acesso a todas as zonas."));
    const readBig = async () => {
      const t = await req.text();
      if (t.length > 2_500_000) throw Object.assign(new Error(tr("corpo grande demais")), { status: 413 });
      try { return JSON.parse(t || "{}"); } catch { throw Object.assign(new Error(tr("JSON inválido")), { status: 400 }); }
    };
    const id = parts[2];
    if (parts[1] === "zones" && req.method === "POST" && !id) return json(await addImportZone(env, who, await readJson()));
    if (parts[1] === "zones" && /^[a-f0-9]{32}$/.test(id || "")) {
      if (req.method === "PATCH") return json(await renameImportZone(env, who, id, await readJson()));
      if (req.method === "DELETE") return json(await deleteImportZoneStep(env, who, id));
    }
    if (parts[1] === "batches" && req.method === "POST" && !id) return json(await startBatch(env, who, await readJson()));
    const bid = Number(id);
    if (parts[1] === "batches" && bid > 0) {
      if (req.method === "POST" && parts[3] === "rows") return json(await addRows(env, who, bid, await readBig()));
      if (req.method === "POST" && parts[3] === "finish") return json(await finishBatch(env, who, bid));
      if (req.method === "DELETE" && !parts[3]) return json(await deleteBatchStep(env, who, bid));
    }
    return json({ error: tr("rota não encontrada") }, 404);
  }
  if (parts[0] === "trusted" || parts[0] === "trusted.csv") {
    if (req.method === "GET") return parts[0] === "trusted.csv"
      ? new Response(await trustedCsv(env), { headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": 'attachment; filename="inventario-confiavel.csv"', "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" } })
      : json(await listTrusted(env));
    requireAnalyst(who);
    if (!allZones) throw new Forbidden(tr("O inventário confiável é global: exige acesso a todas as zonas."));
    const id = Number(parts[1]);
    if (req.method === "POST" && parts[1] === "import") return json(await importTrusted(env, who, String((await readJson()).text || "")));
    if (req.method === "POST") return json(await addTrusted(env, who, await readJson()));
    if (req.method === "PATCH" && id > 0) return json(await updateTrusted(env, who, id, await readJson()));
    if (req.method === "DELETE" && id > 0) return json(await deleteTrusted(env, who, id));
    return json({ error: tr("rota não encontrada") }, 404);
  }
  if (parts[0] === "activity" || parts[0] === "activity.csv") {
    requireAnalyst(who);
    if (!allZones) throw new Forbidden(tr("O registro de atividade cobre todos os usuários: exige acesso a todas as zonas."));
    const days = clampInt(url.searchParams.get("days"), 7, 1, 365);
    if (parts[0] === "activity.csv") {
      return new Response(await activityCsv(env, url.searchParams), { headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": 'attachment; filename="atividade-usuarios.csv"', "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" } });
    }
    if (parts[1] === "users") return json({ items: await activityUsers(env, days) });
    return json({ items: await activityRows(env, url.searchParams) });
  }
  if (parts[0] === "audit" && req.method === "GET") { requireAnalyst(who); return json(await auditLog(env, allowed, url.searchParams)); }
  if (parts[0] === "write" && parts[1] === "catalog") return json(writeCatalog(env));
  // GET /api/intel/ip/:ip  |  /api/intel/asn/:asn  (Intel + Radar da Cloudflare, cache de 24 h no D1; ?refresh=1 força nova consulta)
  if (parts[0] === "intel" && (parts[1] === "ip" || parts[1] === "asn") && parts[2] && req.method === "GET") {
    requireAnalyst(who);
    const refresh = url.searchParams.get("refresh") === "1";
    try {
      const v = decodeURIComponent(parts[2]);
      return json(parts[1] === "ip" ? await intelIp(env, v, refresh) : await intelAsn(env, v, refresh));
    } catch (e) { return json({ error: (e as Error).message }, (e as { status?: number }).status ?? 502); }
  }
  if (parts[0] === "cf-audit") {
    requireAnalyst(who);
    if ((await allowedZoneIds(env, who)) !== null) throw new Forbidden(tr("O log da conta só está disponível para quem vê todas as zonas."));
    return json(await fetchAudit(env, clampInt(new URL(req.url).searchParams.get("days"), 3, 1, 30)));
  }
  if (parts[0] === "alerts") {
    requireAnalyst(who);
    if (parts.length === 1 && req.method === "GET") return json(await alertsView(env));
    // Trocar canais ou testar envia mensagens para fora: só quem vê todas as zonas.
    if (!allZones) throw new Forbidden(tr("Só quem vê todas as zonas pode alterar os alertas."));
    if (parts.length === 1 && req.method === "PUT") return json(await saveAlertCfg(env, who.email, await readJson()));
    if (parts[1] === "test" && req.method === "POST") return json(await testAlert(env, who.email, String((await readJson()).channel || "all")));
    return json({ error: tr("rota não encontrada") }, 404);
  }
  if (parts[0] === "files" && parts[1] && parts[2] === "download" && req.method === "GET") {
    const row = await getRow(env, parts[1]);
    if (!row || (row.kind !== "evidence" && row.kind !== "incident") || !visibleTo(allowed, row.zone_id)) return json({ error: tr("arquivo não encontrado") }, 404);
    requireAnalyst(who);
    const res = await streamFile(env, row);
    if (res.ok) await auditAccess(env, who.email, "report.download", row);
    return res;
  }
  if (parts[0] === "artifacts" && parts[1] && parts[2] === "download" && req.method === "GET") {
    const row = await getRow(env, parts[1]);
    const parent = row?.parent_id ? await getRow(env, row.parent_id) : null;
    if (!row || row.kind !== "artifact" || !parent || !visibleTo(allowed, row.zone_id)) return json({ error: tr("arquivo não encontrado") }, 404);
    const res = await streamFile(env, row);
    if (res.ok) await auditAccess(env, who.email, "report.download", row);
    return res;
  }
  if (parts[0] === "settings") {
    // Aparência dos relatórios: logo (PNG/JPEG no R2 privado) e fonte do Google Fonts.
    if (parts[1] === "branding" && req.method === "GET") return json(await brandingView(env));
    if (parts[1] === "logo" && req.method === "GET") {
      const row = storageReady(env) ? await logoRow(env) : null;
      if (!row) return json({ error: tr("arquivo não encontrado") }, 404);
      return streamFile(env, row, true);
    }
    if (parts[1] === "logo" || parts[1] === "font") {
      requireAnalyst(who);
      if (!allZones) throw new Forbidden(tr("Só quem vê todas as zonas pode alterar a aparência dos relatórios."));
      try {
        if (parts[1] === "logo" && req.method === "POST") {
          const len = Number(req.headers.get("Content-Length") || 0);
          if (len > MAX_LOGO_BYTES + 1024) return json({ error: tr("A logo passa de {0} MB.", [MAX_LOGO_BYTES / 1024 / 1024]) }, 413);
          return json(await uploadLogo(env, who, new Uint8Array(await req.arrayBuffer())));
        }
        if (parts[1] === "logo" && req.method === "DELETE") { requireStorage(env); return json(await removeLogo(env, who)); }
        if (parts[1] === "font" && req.method === "PUT") return json(await setFont(env, who, (await readJson()).family));
      } catch (e) {
        const st = (e as { status?: number }).status;
        if (st && st >= 400 && st < 600 && !(e instanceof Forbidden)) return json({ error: (e as Error).message }, st);
        throw e;
      }
    }
    return json({ error: tr("rota não encontrada") }, 404);
  }
  if (parts[0] === "executive" && req.method === "GET") {
    const kind = url.searchParams.get("kind") === "monthly" ? "monthly" : "weekly";
    const m = await buildReportModel(env, { kind, mode: "rolling", end: null, zones: "all", allowed, lang: getLang() });
    return json({ meta: m.meta, summary: m.summary, daily: m.tech.daily });
  }
  if (parts[0] === "reports") {
    // /api/reports/config (GET|PUT) · /api/reports/preview · /api/reports/pdf?kind=weekly|monthly&zone=<id|all>&mode=closed|rolling&end=YYYY-MM-DD
    if (parts[1] === "config") {
      requireAnalyst(who);
      if (req.method === "GET") return json(await reportsView(env));
      if (!allZones) throw new Forbidden(tr("Só quem vê todas as zonas pode alterar os relatórios agendados."));
      if (req.method === "PUT") return json(await saveReportCfg(env, who.email, await readJson()));
      return json({ error: tr("rota não encontrada") }, 404);
    }
    // POST /api/reports/test-email?encoding=base64|binary — gera o semanal e envia só para quem está logado (diagnóstico do anexo).
    if (parts[1] === "test-email" && req.method === "POST") {
      requireAnalyst(who);
      if (!allZones) throw new Forbidden(tr("Só quem vê todas as zonas pode enviar o teste do relatório."));
      await reportRateLimit(env, who);
      const encoding = url.searchParams.get("encoding") === "binary" ? "binary" : "base64";
      const cfg = await loadReportCfg(env);
      if (!cfg.from) return json({ error: tr("remetente de e-mail não configurado") }, 400);
      const r = await buildReportPdf(env, { kind: "weekly", mode: "rolling", end: null, zones: "all", allowed: null, lang: getLang() });
      assertPdfBytes(r.bytes);
      await emailReport(env, [who.email], cfg.from, r.model, r.bytes.slice(), r.filename, "", encoding);
      return json({ ok: true, to: who.email, encoding, bytes: r.bytes.byteLength, filename: r.filename });
    }
    if ((parts[1] === "pdf" || parts[1] === "preview") && req.method === "GET") {
      const q = url.searchParams;
      const kind = q.get("kind") === "monthly" ? "monthly" : "weekly";
      const zone = q.get("zone") || "all";
      if (zone !== "all" && (!/^[a-f0-9]{32}$/.test(zone) || !canSeeZone(allowed, zone))) return json({ error: tr("zona não encontrada ou fora do escopo") }, 404);
      await reportRateLimit(env, who);
      const o = { kind, mode: q.get("mode") === "rolling" ? "rolling" : "closed", end: q.get("end"), zones: zone === "all" ? "all" : [zone], allowed, lang: getLang() } as const;
      if (parts[1] === "preview") return json(await buildReportModel(env, o));
      const r = await buildReportPdf(env, o);
      const headers: Record<string, string> = { "Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="${r.filename}"`, "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
      // Guarda no R2 (se houver): "todas as zonas" de quem tem escopo restrito não é guardado, porque o arquivo seria visto por outros escopos.
      if (storageReady(env) && (zone !== "all" || allowed === null)) {
        try {
          const row = await persistReport(env, r.model, r.bytes, r.filename, zone, who.email);
          if (row) { headers["X-Report-Id"] = row.id; await auditAccess(env, who.email, "report.generate", row); }
        } catch (e) { console.error("persistir relatório:", (e as Error).message); }
      }
      return new Response(r.bytes, { headers });
    }
    // Lista e download protegidos: sessão do Access → papel → escopo de zona. Nada do bucket é público.
    if (parts[1] === "files" && req.method === "GET") {
      if (!storageReady(env)) return json({ storage: false, files: [] });
      const q = url.searchParams;
      const zone = q.get("zone");
      if (zone && zone !== "all" && (!/^[a-f0-9]{32}$/.test(zone) || !canSeeZone(allowed, zone))) return json({ error: tr("zona não encontrada ou fora do escopo") }, 404);
      return json({ storage: true, files: await listReports(env, allowed, { kind: q.get("kind"), zone, limit: clampInt(q.get("limit"), 50, 1, 200) }) });
    }
    if (parts[1] && /^[a-f0-9]{32}$/.test(parts[1])) {
      const row = await getRow(env, parts[1]);
      // 404 igual para "não existe" e "fora do escopo": não revela a existência de arquivos de outras zonas.
      if (!row || (row.kind !== "weekly" && row.kind !== "monthly") || !visibleTo(allowed, row.zone_id)) return json({ error: tr("arquivo não encontrado") }, 404);
      if (parts[2] === "download" && req.method === "GET") {
        const res = await streamFile(env, row);
        if (res.ok) await auditAccess(env, who.email, "report.download", row);
        return res;
      }
      if (!parts[2] && req.method === "DELETE") {
        requireAnalyst(who);
        await deleteFile(env, row);
        await auditAccess(env, who.email, "report.delete", row);
        return json({ ok: true });
      }
    }
    return json({ error: tr("rota não encontrada") }, 404);
  }
  if (parts[0] === "token" && req.method === "GET") {
    requireAnalyst(who);
    return json({ read: await tokenInfo(env, "read"), write: await tokenInfo(env, "write") });
  }

  // GET /api/health
  if (parts[0] === "health") { requireAnalyst(who); return json(await healthReport(env)); }
  if (parts[0] === "usage") return json(await getBudget(env, env.DB));

  // GET /api/ip/:ip  (investigação entre todas as zonas no escopo)
  if (parts[0] === "ip" && parts[1]) {
    const hours = clampInt(url.searchParams.get("hours"), 720, 1, 24 * 365);
    await guardReport(env, env.DB, null, hours, 1); // consultas por IP usam o índice (client_ip, datetime); só o "mesmo ASN" varre o período
    try {
      return json(await ipReport(env, decodeURIComponent(parts[1]), hours, allowed));
    } catch (e) { return json({ error: (e as Error).message }, 400); }
  }

  if (parts[0] !== "zones" || !parts[1]) return json({ error: tr("rota não encontrada") }, 404);
  const zoneId = parts[1];
  if (!/^[a-f0-9]{32}$/.test(zoneId) || !canSeeZone(allowed, zoneId) || !(await zoneExists(env, zoneId))) {
    return json({ error: tr("zona não encontrada ou fora do escopo") }, 404);
  }
  const sub = parts[2] ?? "";
  const p = url.searchParams;
  if (["write", "sync", "exposure", "advanced", "traffic", "posture", "noc", "volume", "dns-queries", "turnstile"].includes(sub) && await isImportedZone(env, zoneId)) {
    return json({ error: tr("Zona importada por CSV: este recurso depende da API da Cloudflare e não está disponível para ela.") }, 409);
  }

  // Alterações na Cloudflare: /api/zones/:id/write/...
  if (sub === "write") {
    requireAnalyst(who);
    const kind = parts[3], target = parts[4] || "";
    if (kind === "ip-rules-bulk" && req.method === "POST") return json(await bulkIpRules(env, who, zoneId, await readJson()));
    if (kind === "ip-rules" && req.method === "POST") return json(await createIpRule(env, who, zoneId, await readJson()));
    if (kind === "ip-rules" && req.method === "DELETE" && target) return json(await deleteIpRule(env, who, zoneId, target));
    if (kind === "waf-rules" && req.method === "POST" && target === "preview") { try { return json(await previewWafRule(env, who, zoneId, await readJson())); } catch (e) { return json({ error: (e as Error).message }, 400); } }
    if (kind === "waf-rules" && req.method === "POST" && !target) return json(await createWafRule(env, who, zoneId, await readJson()));
    if (kind === "waf-rules" && req.method === "DELETE" && target) return json(await deleteWafRule(env, who, zoneId, target));
    if (kind === "waf-rules" && req.method === "PATCH" && target) return json(await updateWafRule(env, who, zoneId, target, await readJson()));
    if (kind === "settings" && req.method === "PATCH" && target) return json(await updateSetting(env, who, zoneId, target, await readJson()));
    if (kind === "dns" && req.method === "PATCH" && target) return json(await updateDns(env, who, zoneId, target, await readJson()));
    return json({ error: tr("rota não encontrada") }, 404);
  }

  if (req.method === "POST" && sub === "sync") {
    requireAnalyst(who);
    await manualRateLimit(env, who);
    await syncOneZone(env, zoneId);
    return json({ ok: true, message: tr("Sincronização da zona concluída.") }, 200);
  }

  if (req.method === "POST" && sub === "exposure") {
    requireAnalyst(who);
    const last = await db.prepare("SELECT last_run FROM exposure_scan WHERE zone_id = ?").bind(zoneId).first<{ last_run: string }>().catch(() => null);
    if (last && Date.now() - Date.parse(last.last_run) < 300_000) throw new Forbidden(tr("Última varredura há menos de 5 minutos."));
    await manualRateLimit(env, who);
    await scanZone(env, zoneId, { dohCap: 20, ctPages: 3 });
    return json(await exposureView(env, zoneId), 200);
  }

  // Explorador de eventos: /api/zones/:id/explore[.csv] e /explore/saved
  if (sub === "explore" && parts[3] === "saved") {
    try {
      if (req.method === "GET" && !parts[4]) return json({ queries: await listSaved(env, zoneId) });
      requireAnalyst(who);
      if (req.method === "POST" && !parts[4]) return json(await saveQuery(env, zoneId, who.email, await readJson()));
      if (req.method === "DELETE" && parts[4]) return json({ ok: await deleteSaved(env, zoneId, decodeURIComponent(parts[4])) });
    } catch (e) { if (e instanceof QueryError) return json({ error: e.message }, 400); throw e; }
    return json({ error: tr("rota não encontrada") }, 404);
  }
  if (sub === "explore" && parts[3] === "schema") return json(schemaInfo());

  switch (sub) {
    case "explore":
    case "explore.csv": {
      const o = exploreOpts(p);
      await guardReport(env, env.DB, [zoneId], o.hours, o.by ? 3 : 4);
      try {
        if (sub === "explore.csv") {
          return new Response(await exploreCsv(env, zoneId, o), {
            headers: { "Content-Type": "text/csv; charset=utf-8", "Content-Disposition": `attachment; filename="explorador-${zoneId}.csv"`, "Cache-Control": "no-store" },
          });
        }
        return json(await explore(env, zoneId, o));
      } catch (e) {
        if (e instanceof QueryError) return json({ error: e.message }, 400);
        throw e;
      }
    }
    case "timeline": {
      const h = clampInt(p.get("hours"), 24, 1, 24 * 90);
      await guardReport(env, env.DB, [zoneId], h, 3);
      return json(await timelineReport(env, zoneId, { hours: h, ip: cleanIp(p.get("ip")), asn: cleanAsn(p.get("asn")), action: (p.get("action") || "").slice(0, 40) || null, limit: clampInt(p.get("limit"), 300, 50, 500) }));
    }
    case "graph": {
      const h = clampInt(p.get("hours"), 24, 1, 24 * 90);
      await guardReport(env, env.DB, [zoneId], h, 2);
      return json(await graphReport(env, zoneId, { hours: h, ip: cleanIp(p.get("ip")), asn: cleanAsn(p.get("asn")), maxIps: clampInt(p.get("ips"), 15, 3, 40), minEvents: clampInt(p.get("min"), 1, 1, 1000) }));
    }
    case "geo": {
      const h = clampInt(p.get("hours"), 24, 1, 24 * 90);
      await guardReport(env, env.DB, [zoneId], h, 3);
      const cc = (p.get("country") || "").toUpperCase();
      if (cc && !/^[A-Z0-9]{2}$/.test(cc)) throw Object.assign(new Error(tr("País inválido.")), { status: 400 });
      return json(await geoReport(env, zoneId, { hours: h, country: cc || null }));
    }
    case "posture":
      return json(await computePosture(env, zoneId));
    case "exposure":
      return json(await exposureView(env, zoneId));
    case "noc":
      return json(await nocSnapshot(env, zoneId));
    case "volume": {
      const hv = clampInt(p.get("hours"), 24, 1, 168);
      await guardReport(env, env.DB, [zoneId], hv, 5); // 5 consultas à API da Cloudflare: mesma proteção de cota do "traffic".
      return json(await volumeReport(env, zoneId, hv));
    }
    case "dns-queries": {
      const hv = clampInt(p.get("hours"), 24, 1, 168);
      await guardReport(env, env.DB, [zoneId], hv, 1);
      return json(await dnsQueries(env, zoneId, hv));
    }
    case "turnstile": {
      const hv = clampInt(p.get("hours"), 24, 1, 168);
      await guardReport(env, env.DB, [zoneId], hv, 1);
      return json(await turnstileReport(env, zoneId, hv));
    }
    case "mail-auth":
      return json(await mailAuthReport(env, zoneId));
    case "auth-abuse": {
      const hv = clampInt(p.get("hours"), 6, 1, 24);
      await guardReport(env, env.DB, [zoneId], hv, 1);
      return json(await authAbuseReport(env, zoneId, hv));
    }
    case "changes": {
      const days = clampInt(p.get("days"), 30, 1, 180);
      const since = new Date(Date.now() - days * 86400_000).toISOString();
      const r = await db.prepare(
        "SELECT at, section, kind, item, before, after, via FROM config_changes WHERE zone_id = ? AND at >= ? ORDER BY at DESC LIMIT 300",
      ).bind(zoneId, since).all();
      return json({ days, changes: r.results });
    }
    case "advanced":
      return json(await advancedReport(env, zoneId, clampInt(p.get("hours"), 24, 1, 24 * 365), p.has("fresh")));
    case "sankey":
      return json(await sankeyReport(env, zoneId, p.get("kind") || "origin", clampInt(p.get("hours"), 24, 1, 24 * 365)));
    case "actions": {
      const h = clampInt(p.get("hours"), 24, 1, 24 * 365);
      await guardReport(env, env.DB, [zoneId], h, 5);
      return json(await actionsReport(env, zoneId, h));
    }
    case "hunting":
      await guardReport(env, env.DB, [zoneId], clampInt(p.get("hours"), 24, 1, 24 * 365), 10);
      return json(await huntingReport(env, zoneId, p));
    case "targets":
      await guardReport(env, env.DB, [zoneId], clampInt(p.get("hours"), 24, 1, 24 * 365), 4);
      return json(await targetsReport(env, zoneId, clampInt(p.get("hours"), 24, 1, 24 * 365)));
    case "coverage":
      await guardReport(env, env.DB, [zoneId], clampInt(p.get("hours"), 24, 1, 24 * 90), 2);
      return json(await zoneCoverage(env, zoneId, clampInt(p.get("hours"), 24, 1, 24 * 90)));
    case "traffic":
      return json(await trafficReport(env, zoneId, clampInt(p.get("hours"), 24, 1, 24 * 365)));
    case "dns": {
      const r = await db.prepare(
        "SELECT id, type, name, content, proxied, ttl, comment, modified_on FROM dns_records WHERE zone_id = ? ORDER BY name, type",
      ).bind(zoneId).all();
      return json(r.results);
    }

    case "rules": {
      // Hits dos últimos 7 dias numa única varredura agrupada (em vez de uma subconsulta por regra).
      await guardReport(env, env.DB, [zoneId], 168, 1);
      const [rulesets, rules, iar, hits] = await db.batch([
        db.prepare("SELECT * FROM rulesets WHERE zone_id = ? ORDER BY kind DESC, phase").bind(zoneId),
        db.prepare("SELECT * FROM rules WHERE zone_id = ? ORDER BY phase, position").bind(zoneId),
        db.prepare("SELECT * FROM ip_access_rules WHERE zone_id = ? ORDER BY modified_on DESC").bind(zoneId),
        db.prepare("SELECT rule_id, COUNT(*) AS n FROM security_events WHERE zone_id = ? AND datetime >= ? GROUP BY rule_id")
          .bind(zoneId, new Date(Date.now() - 7 * 86400_000).toISOString()),
      ]);
      const h = new Map((hits.results as { rule_id: string; n: number }[]).map((r) => [r.rule_id, r.n]));
      return json({
        rulesets: rulesets.results,
        rules: (rules.results as { id: string }[]).map((r) => ({ ...r, hits_7d: h.get(r.id) ?? 0 })),
        ip_access_rules: iar.results,
      });
    }

    case "settings": {
      const r = await db.prepare("SELECT setting_id, value FROM zone_settings WHERE zone_id = ? ORDER BY setting_id")
        .bind(zoneId).all<{ setting_id: string; value: string }>();
      return json(r.results.map((s) => ({ id: s.setting_id, value: safeParse(s.value) })));
    }

    case "summary": {
      await guardReport(env, env.DB, [zoneId], clampInt(p.get("hours"), 24, 1, 24 * 365), 10);
      const f = eventFilter(zoneId, p);
      const hours = clampInt(p.get("hours"), 24, 1, 24 * 365);
      const bucketLen = hours <= 72 ? 13 : 10; // hora ou dia
      const top = (col: string, n = 10) =>
        db.prepare(`SELECT ${col} AS key, COUNT(*) AS n FROM security_events e WHERE ${f.sql} AND ${col} IS NOT NULL AND ${col} <> ''
                    GROUP BY ${col} ORDER BY n DESC LIMIT ${n}`).bind(...f.args);
      const [total, byAction, bySource, countries, ips, paths, hosts, asns, rulesTop, timeline] = await db.batch([
        db.prepare(`SELECT COUNT(*) AS n, COUNT(DISTINCT client_ip) AS ips FROM security_events e WHERE ${f.sql}`).bind(...f.args),
        top("e.action", 20),
        top("e.source", 20),
        top("e.country"),
        db.prepare(`SELECT client_ip AS key, COUNT(*) AS n, MAX(country) AS country, MAX(client_asn) AS asn,
                           MAX(datetime) AS last_seen
                      FROM security_events e WHERE ${f.sql} AND client_ip IS NOT NULL
                     GROUP BY client_ip ORDER BY n DESC LIMIT 15`).bind(...f.args),
        top("e.path"),
        top("e.host"),
        db.prepare(`SELECT client_asn AS key, MAX(client_asn_desc) AS label, COUNT(*) AS n
                      FROM security_events e WHERE ${f.sql} AND client_asn IS NOT NULL
                     GROUP BY client_asn ORDER BY n DESC LIMIT 10`).bind(...f.args),
        db.prepare(`SELECT e.rule_id AS key, COALESCE(MAX(r.description), MAX(e.description)) AS label,
                           MAX(e.source) AS source, COUNT(*) AS n
                      FROM security_events e LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                     WHERE ${f.sql} AND e.rule_id <> ''
                     GROUP BY e.rule_id ORDER BY n DESC LIMIT 10`).bind(...f.args),
        db.prepare(`SELECT substr(datetime, 1, ${bucketLen}) AS bucket, action, COUNT(*) AS n
                      FROM security_events e WHERE ${f.sql}
                     GROUP BY bucket, action ORDER BY bucket`).bind(...f.args),
      ]);
      return json({
        bucket: bucketLen === 13 ? "hour" : "day",
        total: total.results[0],
        byAction: byAction.results, bySource: bySource.results, countries: countries.results,
        ips: ips.results, paths: paths.results, hosts: hosts.results, asns: asns.results,
        rules: rulesTop.results, timeline: timeline.results,
      });
    }

    case "events": {
      await guardReport(env, env.DB, [zoneId], clampInt(p.get("hours"), 24, 1, 24 * 365), 2);
      const f = eventFilter(zoneId, p);
      const limit = clampInt(p.get("limit"), 100, 1, 500);
      const offset = clampInt(p.get("offset"), 0, 0, 1_000_000);
      const [rows, count] = await db.batch([
        db.prepare(`SELECT e.*, r.description AS rule_description FROM security_events e
                      LEFT JOIN rules r ON r.zone_id = e.zone_id AND r.id = e.rule_id
                     WHERE ${f.sql} ORDER BY e.datetime DESC LIMIT ${limit} OFFSET ${offset}`).bind(...f.args),
        db.prepare(`SELECT COUNT(*) AS n FROM security_events e WHERE ${f.sql}`).bind(...f.args),
      ]);
      return json({ total: (count.results[0] as any)?.n ?? 0, rows: rows.results });
    }

    case "events.csv": {
      await guardReport(env, env.DB, [zoneId], clampInt(p.get("hours"), 24, 1, 24 * 365), 1);
      const f = eventFilter(zoneId, p);
      const r = await db.prepare(
        `SELECT datetime, ray_name, action, source, rule_id, description, client_ip, client_asn, country, host,
                method, path, query, user_agent, edge_status
           FROM security_events e WHERE ${f.sql} ORDER BY datetime DESC LIMIT 50000`,
      ).bind(...f.args).all<Record<string, unknown>>();
      const cols = ["datetime", "ray_name", "action", "source", "rule_id", "description", "client_ip", "client_asn",
        "country", "host", "method", "path", "query", "user_agent", "edge_status"];
            const body = toCsv(cols, r.results);
      return new Response(body, {
        headers: {
          "Content-Type": "text/csv; charset=utf-8",
          "Content-Disposition": `attachment; filename="waf-events-${zoneId}.csv"`,
          "Cache-Control": "no-store",
        },
      });
    }
  }
  return json({ error: tr("rota não encontrada") }, 404);
}

function safeParse(s: string) { try { return JSON.parse(s); } catch { return s; } }
