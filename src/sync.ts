// Coleta periódica: API da Cloudflare → D1, respeitando as cotas do plano gratuito.
//
// Princípios de economia:
//  - Cada execução tem um orçamento de subrequests (SUBREQUEST_BUDGET) e de eventos (MAX_EVENTS_PER_RUN).
//    O que não couber continua na próxima execução (estado salvo por página).
//  - Zonas são atendidas em rodízio: a coletada há mais tempo vai primeiro.
//  - Configuração (DNS, regras, settings) só é regravada quando o hash do conteúdo muda.
//  - Com a cota diária de escrita em 50%+, entra em modo econômico (só eventos mitigados/suspeitos);
//    em 85%+, pausa a gravação de eventos até 00:00 UTC.

import { type Env, nowIso } from "./env";
import { BLOCK_ACTIONS, classify, MITIGATION_ACTIONS, THREAT_MASK, type Signals } from "./hunting";
import {
  getAll, getOne, graphql,
  type Zone, type DnsRecord, type RulesetMeta, type Rule, type IpAccessRule, type ZoneSetting,
} from "./cf";
import { BudgetExceeded, getBudget, type Budget, type Meter, today } from "./usage";
import { dnsKey, dnsSummary, iarSummary, oldItems, recordDrift, ruleKey, ruleSummary, settingSummary, type Items, type Section } from "./drift";
import { tr } from "./i18n";
import { GRAPH_SUSP_MASK } from "./api-viz";
import { aggregateEvents, writeRollup, type RollupEvent } from "./eventRollup";

// Lotes maiores = menos subrequests (cada batch conta 1 dos 50 permitidos por invocação no plano gratuito).
const BATCH = 250;
const SUSPICIOUS = THREAT_MASK;

async function runBatches(db: D1Database, stmts: D1PreparedStatement[]) {
  for (let i = 0; i < stmts.length; i += BATCH) await db.batch(stmts.slice(i, i + BATCH));
}

function stateStmt(db: D1Database, zoneId: string, kind: string, patch: { last_ts?: string | null; error?: string | null }) {
  return db.prepare(
    `INSERT INTO sync_state (zone_id, kind, last_ts, last_run, last_error)
     VALUES (?1, ?2, ?3, ?4, ?5)
     ON CONFLICT(zone_id, kind) DO UPDATE SET
       last_ts = COALESCE(?3, last_ts), last_run = ?4, last_error = ?5`,
  ).bind(zoneId, kind, patch.last_ts ?? null, nowIso(), patch.error ?? null);
}

function allowedList(env: Env): string[] {
  return (env.ALLOWED_ZONES ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
}

async function blockedZoneIds(db: D1Database): Promise<Set<string>> {
  const rows = (await db.prepare("SELECT zone_id FROM zone_blocklist").all<{ zone_id: string }>()).results;
  return new Set(rows.map((r) => r.zone_id));
}

async function sha(s: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

interface StateRow { zone_id: string; kind: string; last_ts: string | null; last_run: string | null; last_error: string | null }

async function loadStates(db: D1Database) {
  const rows = (await db.prepare("SELECT * FROM sync_state").all<StateRow>()).results;
  const map = new Map<string, StateRow>();
  for (const r of rows) map.set(`${r.zone_id}:${r.kind}`, r);
  return map;
}

// ---------------------------------------------------------------- Zonas

export async function syncZones(env: Env): Promise<Zone[]> {
  let zones = await getAll<Zone>(env, "/zones", 50);
  const allow = allowedList(env);
  if (allow.length) zones = zones.filter((z) => allow.includes(z.name.toLowerCase()));
  // Zonas removidas manualmente pelo analista (token sem acesso aos recursos dela) não voltam sozinhas,
  // mesmo que /zones ainda as liste — permissão por recurso (DNS, WAF, settings) é separada da listagem.
  const blocked = await blockedZoneIds(env.DB);
  if (blocked.size) zones = zones.filter((z) => !blocked.has(z.id));

  const ts = nowIso();
  // Upsert que só escreve quando algo mudou (o WHERE evita linhas escritas à toa a cada hora).
  const stmts = zones.map((z) =>
    env.DB.prepare(
      `INSERT INTO zones (id, name, status, plan, paused, account, synced_at) VALUES (?,?,?,?,?,?,?)
       ON CONFLICT(id) DO UPDATE SET name=excluded.name, status=excluded.status, plan=excluded.plan,
         paused=excluded.paused, account=excluded.account, synced_at=excluded.synced_at
       WHERE zones.name IS NOT excluded.name OR zones.status IS NOT excluded.status OR zones.plan IS NOT excluded.plan
         OR zones.paused IS NOT excluded.paused OR zones.account IS NOT excluded.account`,
    ).bind(z.id, z.name, z.status, z.plan?.name ?? null, z.paused ? 1 : 0, z.account?.name ?? null, ts),
  );
  if (zones.length) {
    const ph = zones.map(() => "?").join(",");
    stmts.push(env.DB.prepare(`DELETE FROM zones WHERE status IS NOT 'imported' AND id NOT IN (${ph})`).bind(...zones.map((z) => z.id)));
  }
  if (blocked.size) {
    const ph = [...blocked].map(() => "?").join(",");
    stmts.push(env.DB.prepare(`DELETE FROM zones WHERE id IN (${ph})`).bind(...blocked));
  }
  await runBatches(env.DB, stmts);
  return zones;
}

async function listZones(env: Env): Promise<{ id: string; name: string }[]> {
  const r = await env.DB.prepare("SELECT id, name FROM zones WHERE status IS NOT 'imported' ORDER BY name").all<{ id: string; name: string }>();
  if (r.results.length) return r.results;
  return (await syncZones(env)).map((z) => ({ id: z.id, name: z.name }));
}

// ---------------------------------------------------------------- Configuração (DNS, regras, settings)

/** Grava uma seção só se o conteúdo mudou desde a última gravação. Retorna true se gravou. */
async function writeSection(
  env: Env, zoneId: string, section: string, data: unknown, hashes: Map<string, string>,
  build: () => D1PreparedStatement[], budget: Budget, drift?: () => Promise<void>,
): Promise<boolean> {
  const h = await sha(JSON.stringify(data));
  if (hashes.get(`${zoneId}:${section}`) === h) return false;
  if (!budget.canWriteConfig) throw new Error(tr("cota diária de escrita perto do limite — configuração não atualizada"));
  // Primeira coleta da seção = linha de base: não há o que comparar. Depois, registra o que mudou antes de regravar.
  if (drift && hashes.has(`${zoneId}:${section}`)) await drift().catch((e) => console.error("drift:", (e as Error).message));
  const stmts = build();
  stmts.push(env.DB.prepare(
    "INSERT INTO config_hash (zone_id, section, hash) VALUES (?,?,?) ON CONFLICT(zone_id, section) DO UPDATE SET hash = excluded.hash",
  ).bind(zoneId, section, h));
  await runBatches(env.DB, stmts);
  hashes.set(`${zoneId}:${section}`, h);
  return true;
}

export async function syncZoneConfig(env: Env, zoneId: string, hashes?: Map<string, string>, budget?: Budget): Promise<string[]> {
  const errors: string[] = [];
  const ts = nowIso();
  const db = env.DB;
  const b = budget ?? await getBudget(env, db);
  if (!hashes) {
    hashes = new Map();
    const rows = (await db.prepare("SELECT zone_id, section, hash FROM config_hash WHERE zone_id = ?").bind(zoneId)
      .all<{ zone_id: string; section: string; hash: string }>()).results;
    for (const r of rows) hashes.set(`${r.zone_id}:${r.section}`, r.hash);
  }

  /** Gancho de drift: compara o que está no D1 (antes da regravação) com o que a API devolveu. */
  const drift = (section: Section, after: Items) => async () => recordDrift(env, zoneId, section, await oldItems(env, zoneId, section), after);

  const guard = async (name: string, fn: () => Promise<unknown>) => {
    try { await fn(); }
    catch (e) {
      if (e instanceof BudgetExceeded) throw e;
      errors.push(`${name}: ${(e as Error).message}`);
    }
  };

  await guard("dns", async () => {
    const recs = await getAll<DnsRecord>(env, `/zones/${zoneId}/dns_records`, 100, 100);
    const data = recs.map((r) => [r.id, r.type, r.name, r.content, r.proxied, r.ttl, r.comment, r.modified_on]);
    await writeSection(env, zoneId, "dns", data, hashes!, () => [
      db.prepare("DELETE FROM dns_records WHERE zone_id = ?").bind(zoneId),
      ...recs.map((r) => db.prepare(
        `INSERT OR REPLACE INTO dns_records (id, zone_id, type, name, content, proxied, ttl, comment, modified_on, synced_at)
         VALUES (?,?,?,?,?,?,?,?,?,?)`,
      ).bind(r.id, zoneId, r.type, r.name, r.content, r.proxied ? 1 : 0, r.ttl, r.comment ?? null, r.modified_on ?? null, ts)),
    ], b, drift("dns", new Map(recs.map((r) => [dnsKey(r), dnsSummary({ ...r, proxied: r.proxied ? 1 : 0 })]))));
  });

  await guard("rulesets", async () => {
    const metas = await getOne<RulesetMeta[]>(env, `/zones/${zoneId}/rulesets`);
    const details: { meta: RulesetMeta; rules: Rule[] }[] = [];
    for (const m of metas) {
      if (m.kind !== "zone") { details.push({ meta: m, rules: [] }); continue; }
      try {
        const full = await getOne<RulesetMeta & { rules?: Rule[] }>(env, `/zones/${zoneId}/rulesets/${m.id}`);
        details.push({ meta: m, rules: full.rules ?? [] });
      } catch (e) {
        if (e instanceof BudgetExceeded) throw e;
        errors.push(`ruleset ${m.phase}: ${(e as Error).message}`);
        details.push({ meta: m, rules: [] });
      }
    }
    await writeSection(env, zoneId, "rules", details, hashes!, () => {
      const stmts = [
        db.prepare("DELETE FROM rulesets WHERE zone_id = ?").bind(zoneId),
        db.prepare("DELETE FROM rules WHERE zone_id = ?").bind(zoneId),
      ];
      for (const { meta: m, rules } of details) {
        stmts.push(db.prepare(
          `INSERT OR REPLACE INTO rulesets (id, zone_id, name, phase, kind, description, version, last_updated, synced_at)
           VALUES (?,?,?,?,?,?,?,?,?)`,
        ).bind(m.id, zoneId, m.name, m.phase, m.kind, m.description ?? null, m.version ?? null, m.last_updated ?? null, ts));
        rules.forEach((r, i) => stmts.push(db.prepare(
          `INSERT OR REPLACE INTO rules (id, ruleset_id, zone_id, phase, position, action, expression, description,
             enabled, ref, action_parameters, ratelimit, last_updated, synced_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        ).bind(
          r.id, m.id, zoneId, m.phase, i + 1, r.action ?? null, r.expression ?? null, r.description ?? null,
          r.enabled === false ? 0 : 1, r.ref ?? null,
          r.action_parameters ? JSON.stringify(r.action_parameters) : null,
          r.ratelimit ? JSON.stringify(r.ratelimit) : null, r.last_updated ?? null, ts,
        )));
      }
      return stmts;
    }, b, drift("rules", new Map(details.flatMap(({ rules }) => rules.map((r): [string, string] => [ruleKey(r), ruleSummary({ ...r, enabled: r.enabled === false ? 0 : 1 })]))))); 
  });

  await guard("ip_access_rules", async () => {
    const rules = await getAll<IpAccessRule>(env, `/zones/${zoneId}/firewall/access_rules/rules`, 100, 20);
    await writeSection(env, zoneId, "iar", rules, hashes!, () => [
      db.prepare("DELETE FROM ip_access_rules WHERE zone_id = ?").bind(zoneId),
      ...rules.map((r) => db.prepare(
        `INSERT OR REPLACE INTO ip_access_rules (id, zone_id, mode, target, value, notes, scope, modified_on, synced_at)
         VALUES (?,?,?,?,?,?,?,?,?)`,
      ).bind(r.id, zoneId, r.mode, r.configuration?.target ?? null, r.configuration?.value ?? null,
        r.notes ?? null, r.scope?.type ?? null, r.modified_on ?? null, ts)),
    ], b, drift("iar", new Map(rules.map((r): [string, string] => [r.id, iarSummary({ mode: r.mode, target: r.configuration?.target, value: r.configuration?.value })]))));
  });

  await guard("settings", async () => {
    const settings = await getOne<ZoneSetting[]>(env, `/zones/${zoneId}/settings`);
    const clean = settings.map((s) => [s.id, s.value]);
    await writeSection(env, zoneId, "settings", clean, hashes!, () => [
      db.prepare("DELETE FROM zone_settings WHERE zone_id = ?").bind(zoneId),
      ...settings.map((s) => db.prepare(
        "INSERT OR REPLACE INTO zone_settings (zone_id, setting_id, value, synced_at) VALUES (?,?,?,?)",
      ).bind(zoneId, s.id, JSON.stringify(s.value), ts)),
    ], b, drift("settings", new Map(settings.map((s): [string, string] => [s.id, settingSummary(s.id, s.value)]))));
  });

  await stateStmt(db, zoneId, "config", { error: errors.length ? errors.join(" | ") : null }).run();
  return errors;
}

// ---------------------------------------------------------------- Eventos de segurança (WAF)

const CORE_FIELDS = `
  action clientAsn clientCountryName clientIP clientRequestPath clientRequestQuery
  datetime source userAgent rayName ruleId`;
const EXTENDED_FIELDS = `${CORE_FIELDS}
  rulesetId description kind matchIndex clientASNDescription
  clientRequestHTTPHost clientRequestHTTPMethodName edgeResponseStatus originResponseStatus sampleInterval`;

/**
 * Sinais do WAF por evento. Cada campo depende do plano e dos produtos ativos na zona; o painel pede
 * todos e, se a API recusar algum, remove só aquele e tenta de novo (o resultado fica em memória).
 */
const SIGNAL_FIELDS = [
  "wafAttackScore", "wafSqliAttackScore", "wafXssAttackScore", "wafRceAttackScore",
  "botScore", "ja4", "clientIPClass", "leakedCredentialCheckResult",
];
let extendedOk = true;
/** Campos de sinal recusados pela API, por zona (o plano muda de zona para zona). */
const droppedByZone = new Map<string, Set<string>>();
const savedSignalKey = new Map<string, string>();

interface GqlLimits { maxDuration: number; maxPageSize: number; notOlderThan: number }
const DEFAULT_LIMITS: GqlLimits = { maxDuration: 86400, maxPageSize: 10000, notOlderThan: 2678400 };

async function fetchLimits(env: Env, zoneId: string): Promise<GqlLimits> {
  try {
    const d = await graphql<any>(env,
      `query($z: string) { viewer { zones(filter: { zoneTag: $z }) { settings { firewallEventsAdaptive {
         maxDuration maxPageSize notOlderThan } } } } }`, { z: zoneId });
    const s = d?.viewer?.zones?.[0]?.settings?.firewallEventsAdaptive;
    if (s) return {
      maxDuration: Number(s.maxDuration) || DEFAULT_LIMITS.maxDuration,
      maxPageSize: Math.min(Number(s.maxPageSize) || DEFAULT_LIMITS.maxPageSize, 10000),
      notOlderThan: Number(s.notOlderThan) || DEFAULT_LIMITS.notOlderThan,
    };
  } catch (e) { if (e instanceof BudgetExceeded) throw e; }
  return DEFAULT_LIMITS;
}

async function queryEvents(env: Env, zoneId: string, from: string, to: string, limit: number): Promise<any[]> {
  const run = (fields: string) => graphql<any>(env,
    `query($z: string, $f: FirewallEventsAdaptiveFilter_InputObject) {
       viewer { zones(filter: { zoneTag: $z }) {
         firewallEventsAdaptive(filter: $f, limit: ${Math.floor(limit)}, orderBy: [datetime_ASC]) { ${fields} }
       } } }`,
    { z: zoneId, f: { datetime_geq: from, datetime_leq: to } });
  const unknownField = (msg: string) =>
    msg.includes("unknown field") || msg.includes("cannot query field") || msg.includes("not defined") || msg.includes("does not exist")
    || msg.includes("does not have access"); // plano sem o produto: "zone '...' does not have access to the field 'botscore'"

  let d: any;
  if (extendedOk) {
    // Remove, uma a uma, as colunas de sinal que a API não reconhece.
    for (let attempt = 0; attempt <= SIGNAL_FIELDS.length; attempt++) {
      const dropped = droppedByZone.get(zoneId) ?? new Set<string>();
      droppedByZone.set(zoneId, dropped);
      const signals = SIGNAL_FIELDS.filter((f) => !dropped.has(f));
      try { d = await run(`${EXTENDED_FIELDS} ${signals.join(" ")}`); break; }
      catch (e) {
        if (e instanceof BudgetExceeded) throw e;
        const msg = (e as Error).message;
        const low = msg.toLowerCase();
        if (!unknownField(low)) throw e;
        // A API devolve o nome do campo em minúsculas ('botscore'): compara sem diferenciar maiúsculas.
        const bad = signals.find((f) => low.includes(`'${f.toLowerCase()}'`) || low.includes(`"${f.toLowerCase()}"`) || low.includes(f.toLowerCase()));
        if (bad) { dropped.add(bad); console.warn(`Campo de sinal indisponível nesta zona/plano: ${bad}`); continue; }
        // O erro não aponta um campo de sinal: o problema está no conjunto estendido.
        console.warn("Campos estendidos indisponíveis, usando conjunto básico:", low);
        extendedOk = false;
        break;
      }
    }
    if (d === undefined && !extendedOk) d = await run(CORE_FIELDS);
  } else d = await run(CORE_FIELDS);
  return d?.viewer?.zones?.[0]?.firewallEventsAdaptive ?? [];
}

/** Sinais do WAF de um evento, no formato do motor de hunting. */
function signalsOf(e: any): Signals {
  const n = (v: unknown) => (typeof v === "number" ? v : v == null || v === "" ? null : Number(v));
  return {
    source: e.source, attack: n(e.wafAttackScore), sqli: n(e.wafSqliAttackScore), xss: n(e.wafXssAttackScore),
    rce: n(e.wafRceAttackScore), bot: n(e.botScore), leaked: e.leakedCredentialCheckResult ?? null,
    ipClass: e.clientIPClass ?? null, country: e.clientCountryName ?? null,
  };
}

function eventStmt(db: D1Database, zoneId: string, e: any, c: ReturnType<typeof classify>): D1PreparedStatement {
  return db.prepare(
    `INSERT OR IGNORE INTO security_events (zone_id, datetime, ray_name, action, source, rule_id, ruleset_id,
       description, kind, match_index, client_ip, client_asn, client_asn_desc, country, host, method, path, query,
       user_agent, edge_status, origin_status, sample_interval, hunt_flags, mitre, hunt_match,
       attack_score, sqli_score, xss_score, rce_score, bot_score, ja4, ip_class, leaked_cred)
     VALUES (${Array(33).fill("?").join(",")})`,
  ).bind(
    zoneId, e.datetime, e.rayName ?? "", e.action ?? null, e.source ?? null, e.ruleId ?? "",
    e.rulesetId ?? null, e.description || null, e.kind ?? null, e.matchIndex ?? 0,
    e.clientIP ?? null, e.clientAsn != null ? String(e.clientAsn) : null, e.clientASNDescription || null,
    e.clientCountryName ?? null, e.clientRequestHTTPHost ?? null, e.clientRequestHTTPMethodName ?? null,
    e.clientRequestPath ?? null, e.clientRequestQuery || null, e.userAgent ?? null,
    e.edgeResponseStatus ?? null, e.originResponseStatus ?? null, e.sampleInterval ?? null,
    c.flags, c.techniques.join(",") || null, c.matches.join(",") || null,
    e.wafAttackScore ?? null, e.wafSqliAttackScore ?? null, e.wafXssAttackScore ?? null, e.wafRceAttackScore ?? null,
    e.botScore ?? null, e.ja4 || null, e.clientIPClass || null, e.leakedCredentialCheckResult || null,
  );
}

/** Classifica eventos antigos ainda sem hunt_flags (usa o índice parcial: custo ~zero quando não há pendentes). */
export async function backfillHunting(env: Env, limit = 500): Promise<number> {
  const rows = await env.DB.prepare(
    "SELECT rowid AS rid, path, query, user_agent, source, country, attack_score, sqli_score, xss_score, rce_score, bot_score, ip_class, leaked_cred FROM security_events WHERE hunt_flags IS NULL LIMIT ?",
  ).bind(limit).all<any>();
  if (!rows.results.length) return 0;
  const stmts = rows.results.map((r) => {
    const c = classify(r.path, r.query, r.user_agent, {
      source: r.source, country: r.country, attack: r.attack_score, sqli: r.sqli_score, xss: r.xss_score, rce: r.rce_score,
      bot: r.bot_score, ipClass: r.ip_class, leaked: r.leaked_cred,
    });
    return env.DB.prepare("UPDATE security_events SET hunt_flags = ?, mitre = ?, hunt_match = ? WHERE rowid = ?")
      .bind(c.flags, c.techniques.join(",") || null, c.matches.join(",") || null, r.rid);
  });
  await runBatches(env.DB, stmts);
  return stmts.length;
}

/**
 * Coleta incremental de uma zona, dentro do orçamento. Cada página = 1 consulta GraphQL + 1 batch no D1
 * (eventos + estado + contador diário juntos).
 */
async function syncZoneEvents(
  env: Env, zoneId: string, state: StateRow | undefined, limitsRow: StateRow | undefined,
  m: Meter | undefined, budget: Budget, eventsLeft: { n: number },
): Promise<number> {
  const db = env.DB;
  const L = budget.limits;

  // Limites do dataset: guardados em sync_state (kind='gql_limits') e renovados 1x por dia.
  let gl: GqlLimits | null = null;
  const extra: D1PreparedStatement[] = [];
  if (limitsRow?.last_ts && limitsRow.last_run && Date.now() - Date.parse(limitsRow.last_run) < 86400_000) {
    try { gl = JSON.parse(limitsRow.last_ts); } catch { gl = null; }
  }
  if (!gl) {
    gl = await fetchLimits(env, zoneId);
    extra.push(stateStmt(db, zoneId, "gql_limits", { last_ts: JSON.stringify(gl) }));
  }

  const now = Date.now();
  const end = now - 60_000;
  const oldest = now - (gl.notOlderThan - 600) * 1000;
  const backfill = now - Math.min(Number(env.BACKFILL_HOURS ?? 72), 720) * 3600_000;
  let start = state?.last_ts ? Date.parse(state.last_ts) : backfill;
  if (start < oldest) start = oldest;

  // Atraso grande demais (cota ou pausa longa): pula para perto do presente e registra a lacuna.
  let gapNote: string | null = null;
  if (end - start > L.maxLagHours * 3600_000) {
    const newStart = end - 6 * 3600_000;
    gapNote = tr("Lacuna: eventos de {0} a {1} não foram guardados (atraso acima de {2} h).", [new Date(start).toISOString(), new Date(newStart).toISOString(), L.maxLagHours]);
    start = newStart;
    m?.notes.push(gapNote);
  }

  const windowMs = Math.min(gl.maxDuration, 6 * 3600) * 1000;
  let total = 0;

  while (start < end && eventsLeft.n > 0) {
    const pageSize = Math.min(L.pageSize, gl.maxPageSize, Math.max(100, eventsLeft.n));
    // reserva: 1 consulta GraphQL + lotes do D1 desta página + flush do consumo
    if (m && m.left() < 2 + Math.ceil((pageSize + 4) / BATCH) + 1) break;
    const winEnd = Math.min(start + windowMs, end);
    const rows = await queryEvents(env, zoneId, new Date(start).toISOString(), new Date(winEnd).toISOString(), pageSize);
    // Guarda quais sinais do WAF a API aceitou ou recusou nesta zona (só grava quando muda).
    const refused = [...(droppedByZone.get(zoneId) ?? [])].sort();
    const sigKey = `${extendedOk}:${refused.join(",")}`;
    if (savedSignalKey.get(zoneId) !== sigKey) {
      extra.push(stateStmt(db, zoneId, "signals", {
        last_ts: JSON.stringify({ accepted: SIGNAL_FIELDS.filter((f) => !refused.includes(f)), refused, extended: extendedOk }),
      }));
      savedSignalKey.set(zoneId, sigKey);
    }

    const stmts: D1PreparedStatement[] = [...extra.splice(0)];
    const perDay = new Map<string, number>();
    const rollupEvents: RollupEvent[] = [];
    let kept = 0;
    for (const e of rows) {
      const c = classify(e.clientRequestPath, e.clientRequestQuery, e.userAgent, signalsOf(e));
      // Modo econômico: guarda só o que importa para segurança (mitigado ou com sinal de ataque).
      if (budget.ingest === "economy" && !MITIGATION_ACTIONS.includes(e.action) && !(c.flags & SUSPICIOUS)) {
        if (m) m.eventsSkipped++;
        continue;
      }
      stmts.push(eventStmt(db, zoneId, e, c));
      const day = String(e.datetime).slice(0, 10);
      perDay.set(day, (perDay.get(day) || 0) + 1);
      kept++;
      // Alimenta o rollup do grafo de ataque (eventRollup.ts) com o mesmo evento que acabou de ir pro
      // D1 — mesma classificação (c.flags), sem reler nada: é a mesma linha, só desviada pro R2 também.
      if (e.clientIP) rollupEvents.push({
        datetime: e.datetime, ip: e.clientIP, asn: e.clientAsn != null ? String(e.clientAsn) : null,
        asnDesc: e.clientASNDescription || null, country: e.clientCountryName ?? null, action: e.action ?? null,
        source: e.source ?? null, ruleId: e.ruleId ?? null, ruleDesc: e.description || null,
        host: e.clientRequestHTTPHost ?? null, path: e.clientRequestPath ?? null,
        blocked: BLOCK_ACTIONS.includes(e.action), suspicious: (c.flags & GRAPH_SUSP_MASK) > 0,
      });
    }
    for (const [day, n] of perDay) {
      stmts.push(db.prepare(
        "INSERT INTO ingest_daily (zone_id, day, events) VALUES (?,?,?) ON CONFLICT(zone_id, day) DO UPDATE SET events = events + excluded.events",
      ).bind(zoneId, day, n));
    }
    // Melhor esforço: nunca atrasa nem derruba a ingestão (writeRollup engole os próprios erros), e só
    // roda com folga de subrequest sobrando (R2 não passa pelo medidor de D1/GraphQL deste arquivo).
    if (rollupEvents.length && (!m || m.left() > 4)) {
      await writeRollup(env, zoneId, aggregateEvents(rollupEvents)).catch(() => null);
    }

    const full = rows.length >= pageSize;
    if (full) {
      const last = Date.parse(rows[rows.length - 1].datetime);
      start = last > start ? last : start + 1000;
    } else {
      start = winEnd;
    }
    stmts.push(stateStmt(db, zoneId, "events", { last_ts: new Date(start).toISOString(), error: gapNote }));
    await runBatches(db, stmts);

    total += kept;
    eventsLeft.n -= rows.length;
    if (m) m.eventsIn += kept;
  }
  return total;
}

// ---------------------------------------------------------------- Orquestração (com orçamento)

export async function syncAllEvents(env: Env, budget?: Budget) {
  const m = env.METER;
  const b = budget ?? await getBudget(env, env.DB);
  const results: Record<string, number | string> = {};
  if (b.ingest === "paused") {
    m?.notes.push(tr("Gravação de eventos pausada: {0}% da cota diária de escrita usada.", [(b.writePct * 100).toFixed(0)]));
    return { paused: true, results };
  }
  const zones = await listZones(env);
  const states = await loadStates(env.DB);
  // Rodízio: quem foi coletado há mais tempo vai primeiro.
  zones.sort((a, z) => (states.get(`${a.id}:events`)?.last_run ?? "").localeCompare(states.get(`${z.id}:events`)?.last_run ?? ""));

  const eventsLeft = { n: b.limits.maxEventsPerRun };
  for (const z of zones) {
    if ((m && m.left() < 4) || eventsLeft.n <= 0) { results[z.name] = tr("adiado (orçamento desta execução)"); continue; }
    try {
      results[z.name] = await syncZoneEvents(env, z.id, states.get(`${z.id}:events`), states.get(`${z.id}:gql_limits`), m, b, eventsLeft);
    } catch (e) {
      if (e instanceof BudgetExceeded) { results[z.name] = tr("adiado (orçamento desta execução)"); break; }
      results[z.name] = tr("erro: {0}", [(e as Error).message]);
      try { await stateStmt(env.DB, z.id, "events", { error: (e as Error).message }).run(); } catch { /* orçamento */ }
    }
  }
  if (!m || m.left() > 3) await backfillHunting(env).catch((e) => console.error("backfill hunting:", e));
  return { paused: false, results };
}

export async function syncAllConfig(env: Env, budget?: Budget) {
  const m = env.METER;
  const b = budget ?? await getBudget(env, env.DB);
  const zones = await syncZones(env);
  const states = await loadStates(env.DB);
  const hashes = new Map<string, string>();
  for (const r of (await env.DB.prepare("SELECT zone_id, section, hash FROM config_hash").all<{ zone_id: string; section: string; hash: string }>()).results) {
    hashes.set(`${r.zone_id}:${r.section}`, r.hash);
  }
  zones.sort((a, z) => (states.get(`${a.id}:config`)?.last_run ?? "").localeCompare(states.get(`${z.id}:config`)?.last_run ?? ""));
  const results: Record<string, string[] | string> = {};
  for (const z of zones) {
    // Uma zona de configuração custa ~6–15 subrequests; o resto fica para a próxima hora.
    if (m && m.left() < 14) { results[z.name] = tr("adiado (orçamento desta execução)"); continue; }
    try { results[z.name] = await syncZoneConfig(env, z.id, hashes, b); }
    catch (e) {
      if (e instanceof BudgetExceeded) { results[z.name] = tr("adiado (orçamento desta execução)"); break; }
      results[z.name] = tr("erro: {0}", [(e as Error).message]);
    }
  }
  return results;
}

/** Para a rota de sincronização manual de uma zona. */
export async function syncOneZone(env: Env, zoneId: string) {
  const b = await getBudget(env, env.DB);
  await syncZoneConfig(env, zoneId, undefined, b).catch((e) => console.error(e));
  if (b.ingest === "paused") return;
  const states = await loadStates(env.DB);
  await syncZoneEvents(env, zoneId, states.get(`${zoneId}:events`), states.get(`${zoneId}:gql_limits`), env.METER, b, { n: b.limits.maxEventsPerRun });
}

export { today };
