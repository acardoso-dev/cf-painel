// Recursos de SOC: IOCs, MITRE, simulação de impacto, métricas/SLA e playbooks.

import type { Env } from "./env";
import { tr } from "./i18n";
import { TECHNIQUES, TACTICS, MITIGATION_ACTIONS, sqlList } from "./hunting";
import { cidrInfo } from "./decoder";
import { notify, zoneLink } from "./alerts";

const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });
const inList = (ids: string[]) => ids.map(() => "?").join(",") || "''";

// ------------------------------------------------------------------ IOCs
const IOC_TYPES = ["ip", "asn", "ja4", "ua", "path"] as const;

function cleanIoc(type: string, value: string) {
  const v = String(value || "").trim().slice(0, 300);
  if (!IOC_TYPES.includes(type as any)) throw bad(tr("Tipo de IOC inválido."));
  if (!v) throw bad(tr("Valor vazio."));
  if (type === "ip" && !(/^[0-9a-f:.]+(\/\d{1,3})?$/i.test(v))) throw bad(tr("IP ou CIDR inválido."));
  if (type === "asn" && !/^\d{1,10}$/.test(v.replace(/^AS/i, ""))) throw bad(tr("ASN inválido."));
  return type === "asn" ? v.replace(/^AS/i, "") : v;
}

export async function listIocs(env: Env) {
  const r = await env.DB.prepare(
    `SELECT i.*, COALESCE((SELECT SUM(hits) FROM ioc_hits h WHERE h.ioc_id = i.id),0) AS hits,
            (SELECT MAX(last_seen) FROM ioc_hits h WHERE h.ioc_id = i.id) AS last_hit
       FROM iocs i ORDER BY i.created_at DESC LIMIT 500`).all();
  return r.results;
}

export async function addIocs(env: Env, actor: string, items: { type: string; value: string; note?: string }[], source: string) {
  if (!items.length) throw bad(tr("Nada para importar."));
  if (items.length > 500) throw bad(tr("No máximo 500 IOCs por importação."));
  const now = new Date().toISOString();
  const st: D1PreparedStatement[] = [];
  let skipped = 0;
  for (const it of items) {
    try {
      const v = cleanIoc(it.type, it.value);
      st.push(env.DB.prepare("INSERT OR IGNORE INTO iocs (type,value,note,source,created_at,created_by) VALUES (?,?,?,?,?,?)")
        .bind(it.type, v, (it.note || "").slice(0, 200) || null, source, now, actor));
    } catch { skipped++; }
  }
  if (st.length) await env.DB.batch(st);
  return { ok: true, added: st.length, skipped };
}

export const deleteIoc = (env: Env, id: number) => env.DB.prepare("DELETE FROM iocs WHERE id = ?").bind(id).run().then(() =>
  env.DB.prepare("DELETE FROM ioc_hits WHERE ioc_id = ?").bind(id).run());

export function parseIocText(text: string): { type: string; value: string; note?: string }[] {
  const out: { type: string; value: string; note?: string }[] = [];
  const stix = /\[(ipv4-addr|ipv6-addr|user-agent|url|autonomous-system):?[^\]]*?(?:value|number)\s*=\s*'?([^'\]]+)'?\]/gi;
  if (text.includes("stix") || text.includes("pattern")) {
    let m;
    while ((m = stix.exec(text))) {
      const k = m[1].toLowerCase();
      out.push({ type: k.includes("addr") ? "ip" : k === "autonomous-system" ? "asn" : k === "user-agent" ? "ua" : "path", value: m[2].trim(), note: "STIX" });
    }
    if (out.length) return out;
  }
  for (const line of text.split(/\r?\n/)) {
    const l = line.trim();
    if (!l || l.startsWith("#")) continue;
    const [a, b, ...rest] = l.split(",").map((x) => x.trim());
    if (b && IOC_TYPES.includes(a.toLowerCase() as any)) out.push({ type: a.toLowerCase(), value: b, note: rest.join(",") });
    else if (/^(AS)?\d+$/i.test(a)) out.push({ type: "asn", value: a });
    else if (/^[0-9a-f:.]+(\/\d+)?$/i.test(a)) out.push({ type: "ip", value: a });
    else out.push({ type: a.startsWith("/") ? "path" : "ua", value: a });
  }
  return out;
}

/** Retro-hunt: conta, por IOC e zona, os eventos retidos que casam. Atualiza ioc_hits. */
export async function retroHunt(env: Env, allowed: string[] | null, opts: { days?: number } = {}) {
  const iocs = (await env.DB.prepare("SELECT * FROM iocs WHERE expires_at IS NULL OR expires_at > ?").bind(new Date().toISOString()).all<any>()).results;
  const since = new Date(Date.now() - (opts.days ?? 7) * 86400_000).toISOString();
  const zs = (await env.DB.prepare("SELECT id FROM zones").all<{ id: string }>()).results.map((z) => z.id).filter((z) => !allowed || allowed.includes(z));
  const res: { id: number; type: string; value: string; zone_id: string; hits: number; first: string; last: string }[] = [];
  const zph = inList(zs);
  for (const i of iocs.slice(0, 200)) {
    let cond = "", arg: unknown;
    if (i.type === "ip") {
      const c = i.value.includes("/") ? cidrInfo(i.value) : null;
      if (i.value.includes("/") && !c) continue;
      if (c) { cond = "client_ip LIKE ?"; arg = c.prefix >= 24 ? c.network.split(".").slice(0, 3).join(".") + ".%" : c.network.split(".").slice(0, c.prefix >= 16 ? 2 : 1).join(".") + ".%"; }
      else { cond = "client_ip = ?"; arg = i.value; }
    } else if (i.type === "asn") { cond = "client_asn = ?"; arg = i.value; }
    else if (i.type === "ja4") { cond = "ja4 = ?"; arg = i.value; }
    else if (i.type === "ua") { cond = "instr(lower(user_agent), lower(?)) > 0"; arg = i.value; }
    else { cond = "instr(lower(path), lower(?)) > 0"; arg = i.value; }
    const r = (await env.DB.prepare(
      `SELECT zone_id, COUNT(*) AS n, MIN(datetime) AS f, MAX(datetime) AS l FROM security_events
        WHERE zone_id IN (${zph}) AND datetime >= ? AND ${cond} GROUP BY zone_id`).bind(...zs, since, arg).all<any>()).results;
    for (const x of r) res.push({ id: i.id, type: i.type, value: i.value, zone_id: x.zone_id, hits: x.n, first: x.f, last: x.l });
  }
  if (!allowed) {
    const st = [env.DB.prepare("DELETE FROM ioc_hits")];
    for (const x of res) st.push(env.DB.prepare("INSERT INTO ioc_hits (ioc_id,zone_id,hits,first_seen,last_seen) VALUES (?,?,?,?,?)").bind(x.id, x.zone_id, x.hits, x.first, x.last));
    await env.DB.batch(st.slice(0, 400));
  }
  return { since, checked: iocs.length, matches: res };
}

/** Cron: alerta quando um IOC passa a ter eventos novos desde a última verificação. */
export async function runIocChecks(env: Env) {
  const key = "ioc.last_check";
  const prev = (await env.DB.prepare("SELECT value FROM detect_state WHERE key = ?").bind(key).first<{ value: string }>())?.value
    ?? new Date(Date.now() - 3600_000).toISOString();
  // Exclui CIDR de IP já na consulta (o loop os pula de qualquer forma — ver abaixo) para não gastar
  // uma vaga do LIMIT 200 com um IOC que não vai ser checado; uma importação CSV/STIX com muitas faixas
  // de CIDR cadastradas manualmente, por exemplo, esgotaria o orçamento horário sem essa exclusão.
  const iocs = (await env.DB.prepare("SELECT * FROM iocs WHERE NOT (type = 'ip' AND instr(value, '/') > 0) ORDER BY created_at DESC LIMIT 200").all<any>()).results;
  // Sem filtro de zona a consulta não usa idx_ev_zone_dt e vira varredura completa de security_events a
  // cada IOC, a cada hora — cara mesmo com poucos IOCs. Com zone_id IN (...) o índice (zone_id, datetime)
  // é usado normalmente (como já faz o retroHunt), e sobra só o filtro final por IOC num conjunto bem menor.
  const zoneRows = (await env.DB.prepare("SELECT id, name FROM zones").all<{ id: string; name: string }>()).results;
  const zs = zoneRows.map((z) => z.id);
  const zoneNameOf = new Map(zoneRows.map((z) => [z.id, z.name]));
  const zph = inList(zs);
  const now = new Date().toISOString();
  let sent = 0;
  if (!zs.length) return sent;
  for (const i of iocs) {
    const col = i.type === "ip" ? "client_ip = ?" : i.type === "asn" ? "client_asn = ?" : i.type === "ja4" ? "ja4 = ?" : i.type === "ua" ? "instr(lower(user_agent), lower(?)) > 0" : "instr(lower(path), lower(?)) > 0";
    if (i.type === "ip" && i.value.includes("/")) continue;
    // Agrupado por zona (mesmo WHERE/índice de antes, só o agregado muda) — dá pra ver onde bateu e linkar
    // direto pra zona mais afetada, em vez de um total cego somado de todas as zonas.
    const byZone = (await env.DB.prepare(`SELECT zone_id, COUNT(*) AS n, MAX(host) AS host FROM security_events WHERE zone_id IN (${zph}) AND datetime > ? AND ${col} GROUP BY zone_id ORDER BY n DESC`)
      .bind(...zs, prev, i.value).all<{ zone_id: string; n: number; host: string }>()).results;
    const total = byZone.reduce((s, z) => s + z.n, 0);
    if (total > 0 && sent < 5) {
      const top = byZone[0];
      const topZoneName = zoneNameOf.get(top.zone_id) || "";
      const breakdown = byZone.slice(0, 5).map((z) => `${zoneNameOf.get(z.zone_id) || z.zone_id}: ${z.n}`).join(", ");
      await notify(env, { type: "incident", dedupe: `ioc:${i.id}:${now.slice(0, 13)}`, dedupeHours: 6,
        title: tr("IOC da watchlist visto: {0}", [i.value.slice(0, 80)]),
        lines: [[tr("Tipo"), i.type], [tr("Eventos novos"), String(total)], [tr("Zonas"), breakdown || "—"],
          [tr("Zona mais afetada"), topZoneName || "—"], [tr("Host"), top.host || "—"], [tr("Nota"), i.note || "—"]],
        url: zoneLink(topZoneName, "soc"), linkLabel: tr("Ver no SOC e detecção") });
      sent++;
    }
  }
  await env.DB.prepare("INSERT INTO detect_state (key,value,updated_at) VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at").bind(key, now, now).run();
  return sent;
}

// ------------------------------------------------------------------ MITRE
export async function mitreHeatmap(env: Env, allowed: string[] | null, days: number) {
  const zs = (await env.DB.prepare("SELECT id FROM zones").all<{ id: string }>()).results.map((z) => z.id).filter((z) => !allowed || allowed.includes(z));
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const r = (await env.DB.prepare(
    `SELECT mitre, COUNT(*) AS n FROM security_events WHERE zone_id IN (${inList(zs)}) AND datetime >= ? AND mitre IS NOT NULL AND mitre <> '' GROUP BY mitre`)
    .bind(...zs, since).all<{ mitre: string; n: number }>()).results;
  const count = new Map<string, number>();
  for (const x of r) for (const t of x.mitre.split(",").map((s) => s.trim()).filter(Boolean)) count.set(t, (count.get(t) || 0) + x.n);
  const tactics = TACTICS.map((tc: any) => {
    const name = tc as string;
    return { tactic: name, techniques: Object.values(TECHNIQUES).filter((t) => t.tactic === name).map((t) => ({ id: t.id, name: t.name, count: count.get(t.id) || 0 })) };
  });
  return { days, tactics, total: [...count.values()].reduce((a, b) => a + b, 0) };
}

/** Camada ATT&CK Navigator (v4.5). */
export async function navigatorLayer(env: Env, allowed: string[] | null, days: number) {
  const h = await mitreHeatmap(env, allowed, days);
  const list = h.tactics.flatMap((t) => t.techniques.filter((x) => x.count > 0).map((x) => ({ techniqueID: x.id, score: x.count, tactic: t.tactic.toLowerCase().replace(/ /g, "-") })));
  return {
    name: `WAF ${days}d`, versions: { attack: "16", navigator: "5.1.0", layer: "4.5" }, domain: "enterprise-attack",
    description: "Técnicas observadas nos eventos do WAF", gradient: { colors: ["#ffe766", "#ff6666"], minValue: 0, maxValue: Math.max(1, ...list.map((l) => l.score)) },
    techniques: list,
  };
}

/** Drill-down de uma técnica do mapa: top ofensores e amostra dos eventos que casaram. */
export async function mitreTechniqueEvents(env: Env, allowed: string[] | null, days: number, techniqueId: string) {
  if (!/^T\d{4}(\.\d{3})?$/.test(techniqueId)) throw bad(tr("Técnica inválida."));
  const zs = (await env.DB.prepare("SELECT id FROM zones").all<{ id: string }>()).results.map((z) => z.id).filter((z) => !allowed || allowed.includes(z));
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const zph = inList(zs);
  // "mitre" é uma lista separada por vírgula (ex.: "T1190,T1059"); casa o token inteiro, não substring.
  const match = `','||mitre||',' LIKE ?`;
  const pat = `%,${techniqueId},%`;
  const [offenders, sample, total] = await Promise.all([
    env.DB.prepare(
      `SELECT client_ip, MAX(client_asn_desc) AS asn_desc, MAX(country) AS country, MAX(host) AS host, COUNT(*) AS n, MAX(datetime) AS last
         FROM security_events WHERE zone_id IN (${zph}) AND datetime >= ? AND ${match}
         GROUP BY client_ip ORDER BY n DESC LIMIT 15`).bind(...zs, since, pat).all<{ client_ip: string; asn_desc: string | null; country: string | null; host: string | null; n: number; last: string }>(),
    env.DB.prepare(
      `SELECT datetime, zone_id, host, method, path, client_ip, country, action, edge_status, description, hunt_match
         FROM security_events WHERE zone_id IN (${zph}) AND datetime >= ? AND ${match}
         ORDER BY datetime DESC LIMIT 50`).bind(...zs, since, pat).all(),
    env.DB.prepare(
      `SELECT COUNT(*) AS n FROM security_events WHERE zone_id IN (${zph}) AND datetime >= ? AND ${match}`).bind(...zs, since, pat).first<{ n: number }>(),
  ]);
  return { techniqueId, since, total: total?.n ?? 0, offenders: offenders.results, sample: sample.results };
}

// ------------------------------------------------------------------ Simulação de impacto
const SIM_FIELDS: Record<string, string> = { ip: "client_ip", asn: "client_asn", country: "country", host: "host", path: "path", user_agent: "user_agent", method: "method" };

export async function simulateImpact(env: Env, allowed: string[] | null, zoneId: string, body: any) {
  if (allowed && !allowed.includes(zoneId)) throw bad(tr("Zona não encontrada."), 404);
  const conds = (Array.isArray(body.conditions) ? body.conditions : []).slice(0, 8);
  if (!conds.length) throw bad(tr("Informe ao menos uma condição."));
  const where: string[] = []; const args: unknown[] = [];
  for (const c of conds) {
    const col = SIM_FIELDS[String(c.field)];
    if (!col) throw bad(tr("Campo não suportado na simulação: {0}", [String(c.field)]));
    const vals = String(c.value ?? "").split(/[\s,]+/).filter(Boolean).slice(0, 50);
    if (!vals.length) throw bad(tr("Valor vazio."));
    const neg = c.op === "ne" || c.op === "not_contains";
    let sql: string;
    if (c.op === "contains" || c.op === "not_contains") { sql = vals.map(() => `instr(lower(${col}), lower(?)) > 0`).join(" OR "); args.push(...vals); }
    else if (c.field === "ip" && vals.some((v) => v.includes("/"))) {
      const parts: string[] = [];
      for (const v of vals) {
        const ci = v.includes("/") ? cidrInfo(v) : null;
        if (ci && ci.prefix >= 8) { parts.push("client_ip LIKE ?"); args.push(ci.network.split(".").slice(0, Math.floor(ci.prefix / 8)).join(".") + ".%"); }
        else { parts.push("client_ip = ?"); args.push(v); }
      }
      sql = parts.join(" OR ");
    } else { sql = `${col} IN (${vals.map(() => "?").join(",")})`; args.push(...vals); }
    where.push(neg ? `NOT (${sql})` : `(${sql})`);
  }
  const days = Math.min(Math.max(Number(body.days) || 7, 1), 30);
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const W = `zone_id = ? AND datetime >= ? AND ${where.join(" AND ")}`;
  const A = [zoneId, since, ...args];
  const mit = `action IN (${sqlList(MITIGATION_ACTIONS)})`;
  const [tot, top, hosts, paths, ok] = await env.DB.batch([
    env.DB.prepare(`SELECT COUNT(*) AS n, COUNT(DISTINCT client_ip) AS ips, TOTAL(CASE WHEN ${mit} THEN 1 ELSE 0 END) AS already,
                      TOTAL(CASE WHEN COALESCE(hunt_flags,0) = 0 AND NOT (${mit}) THEN 1 ELSE 0 END) AS benign
                    FROM security_events WHERE ${W}`).bind(...A),
    env.DB.prepare(`SELECT client_ip AS k, COUNT(*) AS n FROM security_events WHERE ${W} GROUP BY 1 ORDER BY n DESC LIMIT 8`).bind(...A),
    env.DB.prepare(`SELECT host AS k, COUNT(*) AS n FROM security_events WHERE ${W} GROUP BY 1 ORDER BY n DESC LIMIT 8`).bind(...A),
    env.DB.prepare(`SELECT path AS k, COUNT(*) AS n FROM security_events WHERE ${W} AND COALESCE(hunt_flags,0) = 0 GROUP BY 1 ORDER BY n DESC LIMIT 8`).bind(...A),
    env.DB.prepare(`SELECT COUNT(*) AS n FROM security_events WHERE ${W} AND origin_status BETWEEN 200 AND 299 AND COALESCE(hunt_flags,0) = 0`).bind(...A),
  ]);
  const t = tot.results[0] as any;
  return {
    days, matched: t.n, ips: t.ips, alreadyMitigated: t.already, newlyAffected: t.n - t.already,
    likelyFalsePositives: t.benign,
    legitimateLooking: (ok.results[0] as any).n,
    topIps: top.results, topHosts: hosts.results, benignPaths: paths.results,
    verdict: t.n === 0 ? tr("Sem eventos casando nos últimos {0} dias.", [days])
      : t.benign > t.n * 0.3 ? tr("Atenção: boa parte dos eventos parece tráfego legítimo (sem sinal de ataque). Prefira Managed Challenge a Block.")
      : tr("Impacto aparentemente restrito a tráfego com sinal de ataque."),
    note: tr("Baseado nos eventos retidos do WAF; tráfego que não gerou evento não aparece."),
  };
}

// ------------------------------------------------------------------ Métricas de SOC e SLA
const avg = (a: number[]) => (a.length ? Math.round(a.reduce((x, y) => x + y, 0) / a.length / 60000) : null);

export async function socMetrics(env: Env, allowed: string[] | null, days: number) {
  const since = new Date(Date.now() - days * 86400_000).toISOString();
  const list = (await env.DB.prepare(
    `SELECT id, zone_id, severity, status, first_seen, created_at, updated_at FROM incidents WHERE created_at >= ? LIMIT 2000`).bind(since).all<any>()).results
    .filter((i) => !allowed || allowed.includes(i.zone_id));
  const ids = list.map((i) => i.id).slice(0, 500);
  const acts = ids.length ? (await env.DB.prepare(
    `SELECT incident_id, at, type, text FROM incident_activity WHERE incident_id IN (${inList(ids)}) AND type IN ('status','assign') ORDER BY at`).bind(...ids).all<any>()).results : [];
  const firstAck = new Map<number, string>(), resolved = new Map<number, string>();
  for (const a of acts) {
    if (!firstAck.has(a.incident_id)) firstAck.set(a.incident_id, a.at);
    if (a.type === "status" && /Resolvido|Resolved/.test(a.text || "")) resolved.set(a.incident_id, a.at);
  }
  const mttd: number[] = [], mtta: number[] = [], mttr: number[] = [];
  const bySev: Record<string, { total: number; open: number }> = {};
  const aging = { "<1h": 0, "1-24h": 0, "1-7d": 0, ">7d": 0 };
  for (const i of list) {
    const c = Date.parse(i.created_at);
    mttd.push(Math.max(0, c - Date.parse(i.first_seen)));
    const a = firstAck.get(i.id); if (a) mtta.push(Math.max(0, Date.parse(a) - c));
    const r = resolved.get(i.id); if (r) mttr.push(Math.max(0, Date.parse(r) - c));
    const s = (bySev[i.severity] ||= { total: 0, open: 0 });
    s.total++;
    if (i.status !== "resolved") {
      s.open++;
      const age = Date.now() - c;
      aging[age < 3600e3 ? "<1h" : age < 86400e3 ? "1-24h" : age < 7 * 86400e3 ? "1-7d" : ">7d"]++;
    }
  }
  const slaMin = Number(env.SLA_ACK_MINUTES) || 30;
  const breached = list.filter((i) => i.status === "new" && (i.severity === "Crítica" || i.severity === "Alta") && Date.now() - Date.parse(i.created_at) > slaMin * 60000).length;
  return { days, incidents: list.length, mttdMin: avg(mttd), mttaMin: avg(mtta), mttrMin: avg(mttr), bySeverity: bySev, openAging: aging, slaAckMinutes: slaMin, slaBreached: breached };
}

/** Cron: escala incidentes críticos/altos ainda "novos" após o SLA de reconhecimento. */
export async function runSlaChecks(env: Env) {
  const slaMin = Number(env.SLA_ACK_MINUTES) || 30;
  const list = (await env.DB.prepare(
    `SELECT i.id, i.title, i.severity, i.created_at, i.events, i.ip_count, i.assigned_to, z.name AS zone
     FROM incidents i JOIN zones z ON z.id = i.zone_id
      WHERE i.status = 'new' AND i.severity IN ('Crítica','Alta') AND i.created_at < ? AND i.created_at > ? LIMIT 10`)
    .bind(new Date(Date.now() - slaMin * 60000).toISOString(), new Date(Date.now() - 3 * 86400_000).toISOString()).all<any>()).results;
  for (const i of list) {
    const min = Math.round((Date.now() - Date.parse(i.created_at)) / 60000);
    await notify(env, { type: "incident", dedupe: `sla:${i.id}`, dedupeHours: 12,
      title: tr("ESCALONAMENTO: incidente {0} sem reconhecimento há mais de {1} min", [i.severity, slaMin]),
      lines: [
        [tr("Zona"), i.zone], [tr("Incidente"), `#${i.id} ${i.title}`.slice(0, 160)], [tr("Severidade"), i.severity],
        [tr("Eventos"), String(i.events)], [tr("IPs envolvidos"), String(i.ip_count ?? 1)],
        [tr("Responsável"), i.assigned_to || tr("ninguém designado")], [tr("Sem reconhecer há"), `${min} min`],
        [tr("Criado em"), i.created_at],
      ],
      url: zoneLink(i.zone, "incidents", { id: String(i.id) }), linkLabel: tr("Abrir o incidente") });
  }
  return list.length;
}

// ------------------------------------------------------------------ Playbooks
interface Step { id: string; phase: "contencao" | "erradicacao" | "recuperacao"; text: string }
const BASE: Step[] = [
  { id: "c1", phase: "contencao", text: tr("Confirmar o incidente e registrar horário e fonte da detecção") },
  { id: "c2", phase: "contencao", text: tr("Simular o impacto e bloquear/desafiar os IPs ou ASN atacantes no WAF") },
  { id: "c3", phase: "contencao", text: tr("Preservar as evidências (snapshot dos eventos) antes de qualquer limpeza") },
  { id: "e1", phase: "erradicacao", text: tr("Verificar se alguma requisição suspeita foi respondida com 2xx pela origem") },
  { id: "e2", phase: "erradicacao", text: tr("Revisar logs da aplicação/origem dos hosts afetados") },
  { id: "r1", phase: "recuperacao", text: tr("Monitorar por 24 h a reincidência dos mesmos IOCs") },
  { id: "r2", phase: "recuperacao", text: tr("Registrar lições aprendidas e classificar o incidente") },
];
const EXTRA: Record<string, Step[]> = {
  T1190: [{ id: "x1", phase: "erradicacao", text: tr("Aplicar correção/virtual patching da vulnerabilidade explorada e confirmar a regra gerenciada em Block") }],
  T1110: [{ id: "x2", phase: "contencao", text: tr("Forçar redefinição de senha das contas visadas e exigir MFA") }],
  T1078: [{ id: "x3", phase: "erradicacao", text: tr("Revogar sessões e credenciais da conta que apareceu em vazamento") }],
  T1595: [{ id: "x4", phase: "contencao", text: tr("Reduzir exposição: esconder painéis e caminhos sensíveis atrás do Access") }],
};

export async function playbook(env: Env, incidentId: number) {
  const inc = await env.DB.prepare("SELECT techniques FROM incidents WHERE id = ?").bind(incidentId).first<{ techniques: string | null }>();
  if (!inc) return null;
  const techs = String(inc.techniques || "").split(",").map((s) => s.trim().split(".")[0]);
  const steps = [...BASE, ...Object.entries(EXTRA).filter(([k]) => techs.includes(k)).flatMap(([, v]) => v)];
  const done = (await env.DB.prepare("SELECT * FROM playbook_progress WHERE incident_id = ?").bind(incidentId).all<any>()).results;
  const dm = new Map(done.map((d) => [d.step_id, d]));
  return { steps: steps.map((s) => ({ ...s, done: dm.has(s.id), by: dm.get(s.id)?.done_by, at: dm.get(s.id)?.done_at })) };
}

export async function togglePlaybookStep(env: Env, actor: string, incidentId: number, stepId: string, done: boolean) {
  const pb = await playbook(env, incidentId);
  if (!pb || !pb.steps.some((s) => s.id === stepId)) throw bad(tr("Etapa inválida."));
  if (done) await env.DB.prepare("INSERT OR REPLACE INTO playbook_progress (incident_id,step_id,done_by,done_at) VALUES (?,?,?,?)").bind(incidentId, stepId, actor, new Date().toISOString()).run();
  else await env.DB.prepare("DELETE FROM playbook_progress WHERE incident_id = ? AND step_id = ?").bind(incidentId, stepId).run();
  return playbook(env, incidentId);
}
