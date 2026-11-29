// Proteção dos limites do plano gratuito.
//
// Limites (conta inteira, Workers Free) — https://developers.cloudflare.com/d1/platform/limits/
//   D1: 5 milhões de linhas lidas/dia, 100 mil linhas escritas/dia, 500 MB por banco, 5 GB por conta,
//       50 consultas por invocação do Worker. Reset diário às 00:00 UTC.
//   Workers: 100 mil requisições/dia, 10 ms de CPU por invocação, 50 subrequests externos por invocação,
//       5 Cron Triggers por conta.
//   API Cloudflare: 1.200 req/5 min; GraphQL: ~300 consultas/5 min.
//
// Como os limites do D1 são por CONTA (somam todos os bancos), o painel só usa uma fração
// (USAGE_SHARE) e mede o próprio consumo a partir de meta.rows_read / rows_written / size_after.

import { getLang, tr } from "./i18n";
import type { Env } from "./env";

// ===================================================================== configuração

export interface Limits {
  readsPerDay: number;
  writesPerDay: number;
  maxDbBytes: number;
  share: number;
  subrequests: number;
  maxEventsPerRun: number;
  pageSize: number;
  maxLagHours: number;
  minKeepHours: number;
}

const num = (v: string | undefined, d: number) => (v !== undefined && v !== "" && Number.isFinite(Number(v)) ? Number(v) : d);

export function limits(env: Env): Limits {
  return {
    readsPerDay: num(env.D1_READS_PER_DAY, 5_000_000),
    writesPerDay: num(env.D1_WRITES_PER_DAY, 100_000),
    maxDbBytes: num(env.D1_MAX_DB_MB, 500) * 1024 * 1024,
    share: Math.min(Math.max(num(env.USAGE_SHARE, 0.7), 0.05), 1),
    subrequests: num(env.SUBREQUEST_BUDGET, 45),
    maxEventsPerRun: num(env.MAX_EVENTS_PER_RUN, 1500),
    pageSize: Math.min(num(env.EVENTS_PAGE_SIZE, 1000), 10000),
    maxLagHours: num(env.MAX_LAG_HOURS, 36),
    minKeepHours: num(env.MIN_KEEP_HOURS, 48),
  };
}

export const today = () => new Date().toISOString().slice(0, 10);

// ===================================================================== medidor por invocação

export class BudgetExceeded extends Error {
  constructor(what: string) { super(tr("Orçamento de {0} desta execução esgotado (limite do plano gratuito)", [what])); }
}

export class Meter {
  rowsRead = 0;
  rowsWritten = 0;
  queries = 0;
  apiCalls = 0;
  subrequests = 0;
  sizeAfter: number | null = null;
  eventsIn = 0;
  eventsSkipped = 0;
  eventsDeleted = 0;
  notes: string[] = [];
  constructor(public maxSubrequests: number) {}

  tick(kind: "api" | "d1" | "cache") {
    if (this.subrequests + 1 > this.maxSubrequests) throw new BudgetExceeded("subrequests");
    this.subrequests++;
    if (kind === "api") this.apiCalls++;
    else if (kind === "d1") this.queries++;
  }
  record(meta: any) {
    if (!meta) return;
    this.rowsRead += Number(meta.rows_read || 0);
    this.rowsWritten += Number(meta.rows_written || 0);
    if (meta.size_after) this.sizeAfter = Number(meta.size_after);
  }
  /** Quantos subrequests ainda podem ser feitos nesta invocação. */
  left() { return this.maxSubrequests - this.subrequests; }
  get active() { return this.queries + this.apiCalls > 0; }
}

// ===================================================================== D1 medido

class MeteredStatement {
  constructor(public inner: D1PreparedStatement, private m: Meter) {}
  bind(...values: unknown[]) { return new MeteredStatement(this.inner.bind(...values), this.m); }
  async all<T = Record<string, unknown>>() {
    this.m.tick("d1");
    const r = await this.inner.all<T>();
    this.m.record(r.meta);
    return r;
  }
  async run<T = Record<string, unknown>>() {
    this.m.tick("d1");
    const r = await this.inner.run<T>();
    this.m.record(r.meta);
    return r;
  }
  async first<T = Record<string, unknown>>(): Promise<T | null> {
    const r = await this.all<T>();
    return (r.results[0] as T) ?? null;
  }
  async raw<T = unknown[]>() {
    this.m.tick("d1");
    return this.inner.raw<T>();
  }
}

/** Envolve o binding do D1 para contar linhas lidas/escritas e consultas (1 subrequest por chamada/batch). */
export function meteredDb(db: D1Database, m: Meter): D1Database {
  const wrapped = {
    prepare: (q: string) => new MeteredStatement(db.prepare(q), m),
    batch: async (stmts: MeteredStatement[]) => {
      m.tick("d1");
      const rs = await db.batch(stmts.map((s) => (s instanceof MeteredStatement ? s.inner : (s as unknown as D1PreparedStatement))));
      for (const r of rs) m.record(r.meta);
      return rs;
    },
    exec: async (q: string) => { m.tick("d1"); return db.exec(q); },
    dump: () => db.dump(),
    withSession: (c?: string) => db.withSession(c as never),
  };
  return wrapped as unknown as D1Database;
}

// ===================================================================== consumo diário persistido

export interface UsageRow {
  day: string; rows_read: number; rows_written: number; d1_queries: number; api_calls: number;
  db_size: number | null; events_in: number; events_skipped: number; events_deleted: number; notes: string | null;
}

/** Soma o consumo desta invocação ao total do dia (custa ~2 linhas escritas). */
export async function flushUsage(raw: D1Database, m: Meter) {
  if (!m.active) return;
  try {
    await raw.prepare(
      `INSERT INTO usage_daily (day, rows_read, rows_written, d1_queries, api_calls, db_size, events_in, events_skipped, events_deleted, notes, updated_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
       ON CONFLICT(day) DO UPDATE SET
         rows_read = rows_read + excluded.rows_read, rows_written = rows_written + excluded.rows_written,
         d1_queries = d1_queries + excluded.d1_queries, api_calls = api_calls + excluded.api_calls,
         db_size = COALESCE(excluded.db_size, db_size), events_in = events_in + excluded.events_in,
         events_skipped = events_skipped + excluded.events_skipped, events_deleted = events_deleted + excluded.events_deleted,
         notes = COALESCE(excluded.notes, notes), updated_at = excluded.updated_at`,
    ).bind(
      today(), m.rowsRead, m.rowsWritten + 2, m.queries + 1, m.apiCalls, m.sizeAfter,
      m.eventsIn, m.eventsSkipped, m.eventsDeleted, m.notes.length ? m.notes.join(" | ").slice(0, 500) : null, new Date().toISOString(),
    ).run();
  } catch (e) {
    console.error("flushUsage:", (e as Error).message);
  }
}

export interface Budget {
  limits: Limits;
  usage: UsageRow;
  readsCap: number;
  writesCap: number;
  readPct: number;
  writePct: number;
  size: number | null;
  sizePct: number | null;
  /** full = grava tudo · economy = só eventos mitigados/suspeitos · paused = não grava eventos */
  ingest: "full" | "economy" | "paused";
  canWriteConfig: boolean;
  canReport: boolean;
}

export async function getBudget(env: Env, db: D1Database): Promise<Budget> {
  const L = limits(env);
  let usage: UsageRow = {
    day: today(), rows_read: 0, rows_written: 0, d1_queries: 0, api_calls: 0, db_size: null,
    events_in: 0, events_skipped: 0, events_deleted: 0, notes: null,
  };
  let size: number | null = null;
  try {
    const rows = (await db.prepare(
      "SELECT * FROM usage_daily ORDER BY day DESC LIMIT 3",
    ).all<UsageRow>()).results;
    const t = rows.find((r) => r.day === today());
    if (t) usage = t;
    size = rows.find((r) => r.db_size)?.db_size ?? null;
  } catch { /* tabela ainda não migrada */ }

  const readsCap = L.readsPerDay * L.share;
  const writesCap = L.writesPerDay * L.share;
  const readPct = usage.rows_read / readsCap;
  const writePct = usage.rows_written / writesCap;
  return {
    limits: L, usage, readsCap, writesCap, readPct, writePct, size,
    sizePct: size ? size / L.maxDbBytes : null,
    ingest: writePct < 0.5 ? "full" : writePct < 0.85 ? "economy" : "paused",
    canWriteConfig: writePct < 0.9,
    canReport: readPct < 0.9,
  };
}

// ===================================================================== guarda de custo dos relatórios

export class QuotaError extends Error {
  status = 429;
}

/**
 * Estima quantas linhas um relatório vai ler (eventos no período × consultas do relatório) usando a
 * tabela pequena ingest_daily, e recusa relatórios que comeriam uma fatia grande da cota restante.
 */
export async function guardReport(env: Env, db: D1Database, zoneIds: string[] | null, hours: number, queries: number) {
  const b = await getBudget(env, db);
  if (!b.canReport) {
    throw new QuotaError(
      tr("A cota diária de leitura do D1 reservada ao painel está em {0}%. ", [(b.readPct * 100).toFixed(0)]) +
      tr("Relatórios pesados ficam suspensos até 00:00 UTC (21:00 em Brasília) para não estourar o plano gratuito."),
    );
  }
  const since = new Date(Date.now() - hours * 3600_000).toISOString().slice(0, 10);
  let rows = 0;
  try {
    const filter = zoneIds ? ` AND zone_id IN (${zoneIds.map(() => "?").join(",")})` : "";
    const r = await db.prepare(`SELECT COALESCE(SUM(events),0) AS n, COUNT(DISTINCT day) AS d FROM ingest_daily WHERE day >= ?${filter}`)
      .bind(since, ...(zoneIds ?? [])).first<{ n: number; d: number }>();
    // ingest_daily é diário: para janelas curtas, proporcionaliza pelo número de horas.
    const days = Math.max(1, Number(r?.d || 1));
    rows = Number(r?.n || 0) * Math.min(1, hours / (days * 24));
  } catch { /* sem estimativa */ }
  const estimate = Math.round(rows * queries);
  const remaining = Math.max(0, b.readsCap - b.usage.rows_read);
  if (estimate > remaining * 0.25) {
    throw new QuotaError(
      tr("Este relatório leria ~{0} linhas do D1 ({1}% do que resta da cota de hoje). ", [estimate.toLocaleString("pt-BR"), Math.round((estimate / Math.max(1, remaining)) * 100)]) +
      tr("Escolha um período menor."),
    );
  }
  return { estimate, remaining };
}

// ===================================================================== limpeza por tamanho e retenção

/**
 * Mantém o banco abaixo do limite: se o tamanho passar de 75% do máximo, apaga os eventos mais
 * antigos (por rowid, sem varrer a tabela) até ficar abaixo de 65%, nunca apagando as últimas
 * MIN_KEEP_HOURS. Também aplica RETENTION_DAYS por zona usando o índice (zone_id, datetime).
 */
export async function enforceStorage(env: Env, db: D1Database, m: Meter, b: Budget) {
  const L = b.limits;
  const out = { size: b.size, deletedBySize: 0, deletedByAge: 0, note: "" as string };
  const chunk = 2000;

  // 1) retenção por idade (por zona, via índice)
  const days = num(env.RETENTION_DAYS, 90);
  const cutoff = new Date(Date.now() - days * 86400_000).toISOString();
  const zones = (await db.prepare("SELECT id FROM zones").all<{ id: string }>()).results;
  for (const z of zones) {
    if (m.left() < 6 || b.writePct > 0.98) break;
    const r = await db.prepare(
      "DELETE FROM security_events WHERE rowid IN (SELECT rowid FROM security_events WHERE zone_id = ? AND datetime < ? LIMIT ?)",
    ).bind(z.id, cutoff, chunk).run();
    out.deletedByAge += r.meta.changes || 0;
  }

  // 2) limite de tamanho (histerese 75% → 65%)
  const probe = await db.prepare("SELECT 1 AS ok").all();
  let size = Number(probe.meta.size_after || 0) || b.size || 0;
  const high = L.maxDbBytes * 0.75;
  const low = L.maxDbBytes * 0.65;
  if (size > high) {
    const keepFrom = new Date(Date.now() - L.minKeepHours * 3600_000).toISOString();
    for (let i = 0; i < 5 && size > low; i++) {
      if (m.left() < 4) break;
      const r = await db.prepare(
        "DELETE FROM security_events WHERE rowid IN (SELECT rowid FROM security_events WHERE datetime < ? ORDER BY rowid LIMIT ?)",
      ).bind(keepFrom, chunk).run();
      const n = r.meta.changes || 0;
      out.deletedBySize += n;
      const newSize = Number(r.meta.size_after || 0);
      if (!n) {
        out.note = tr("Banco em {0} MB, mas só restam eventos das últimas {1} h — limpeza interrompida (reduza RETENTION_DAYS ou o volume coletado).", [(size / 1048576).toFixed(0), L.minKeepHours]);
        break;
      }
      if (newSize) size = newSize;
    }
    if (out.deletedBySize && !out.note) out.note = tr("Limpeza por tamanho: {0} eventos antigos removidos (banco em {1} MB).", [out.deletedBySize, (size / 1048576).toFixed(1)]);
  }
  out.size = size;

  // 3) tabelas auxiliares
  const old = new Date(Date.now() - Math.max(days, 90) * 86400_000).toISOString().slice(0, 10);
  if (m.left() > 2) {
    await db.batch([
      db.prepare("DELETE FROM usage_daily WHERE day < ?").bind(old),
      db.prepare("DELETE FROM ingest_daily WHERE day < ?").bind(old),
    ]);
  }

  m.eventsDeleted += out.deletedByAge + out.deletedBySize;
  if (out.note) m.notes.push(out.note);
  return out;
}

// ===================================================================== cache de respostas (Cache API)

/**
 * Cacheia respostas GET da API por alguns minutos (a coleta roda a cada 10 min), evitando reler o D1
 * a cada clique. `?fresh=1` força recálculo. Em *.workers.dev o Cache API não persiste (inofensivo).
 */
export async function withCache(req: Request, ctx: ExecutionContext, ttl: number, m: Meter | undefined, fn: () => Promise<Response>, scope = "all") {
  if (req.method !== "GET") return fn();
  const url = new URL(req.url);
  const fresh = url.searchParams.has("fresh");
  url.searchParams.delete("fresh");
  url.searchParams.delete("v");
  url.searchParams.sort();
  // O perfil de acesso entra na chave: usuários com zonas diferentes nunca compartilham resposta.
  url.searchParams.set("__scope", scope);
  url.searchParams.set("__lang", getLang());
  const key = new Request(url.toString(), { method: "GET" });
  const cache = caches.default;
  if (!fresh) {
    try {
      m?.tick("cache");
      const hit = await cache.match(key);
      if (hit) {
        const r = new Response(hit.body, hit);
        r.headers.set("X-Panel-Cache", "HIT");
        r.headers.set("Cache-Control", "no-store");
        return r;
      }
    } catch { /* sem cache */ }
  }
  const res = await fn();
  if (res.ok) {
    try {
      m?.tick("cache");
      const toStore = new Response(res.clone().body, res);
      toStore.headers.set("Cache-Control", `max-age=${ttl}`);
      ctx.waitUntil(cache.put(key, toStore));
    } catch { /* orçamento esgotado: só não cacheia */ }
  }
  res.headers.set("X-Panel-Cache", "MISS");
  return res;
}
