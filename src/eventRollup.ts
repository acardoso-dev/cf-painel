// Rollup diário de eventos por zona, no R2 — evita reler o D1 pro grafo de ataque (api-viz.ts: graphReport).
//
// Por quê: graphReport faz duas varreduras completas de security_events por zona/janela (a primeira só
// pra achar os IPs mais ativos, a segunda pra detalhar o que eles fizeram). Numa zona barulhenta, abrir
// o grafo algumas vezes já consome uma fatia grande da cota diária de leitura do D1 — e como a tela tem
// vários filtros (período, foco em IP/ASN, "top N"), o cache de resposta de 5 min (withCache) nem
// sempre acerta, porque cada combinação de filtro é uma chave de cache diferente.
//
// Como: a cada ciclo de sincronização (sync.ts), os eventos já estão em memória (vieram da API da
// Cloudflare) antes de serem gravados no D1 — aproveitamos essa mesma passada pra somar, por dia (UTC)
// e por zona, as mesmas dimensões que o grafo agrupa (IP, ASN, ação, fonte, regra, host, path). O
// resultado vai pro R2 como um JSON por dia (rollup/<zona>/<dia>.json), lido e mesclado com o que já
// tinha (vários ciclos de 10 min dentro do mesmo dia se acumulam no mesmo arquivo).
//
// Leitura: dado um intervalo, soma os arquivos dos dias daquele intervalo — um GET por dia, não por
// hora, pra não estourar o limite de subrequests por invocação do Workers (free plan). Só serve do
// rollup quando TODOS os dias do intervalo estão no R2 e a janela cabe em MAX_DAYS; do contrário cai
// pro SQL ao vivo (zona recém-conectada, retenção expirada, R2 não configurado, ou janela longa demais)
// — nunca mostra número parcial silenciosamente. Só cobre a visão sem filtro de IP/ASN (a maioria dos
// acessos ao grafo); com filtro, o SQL original continua sendo usado.

import type { Env } from "./env";
import { normPath } from "./api-viz";

export interface RollupEvent {
  datetime: string; ip: string; asn: string | null; asnDesc: string | null; country: string | null;
  action: string | null; source: string | null; ruleId: string | null; ruleDesc: string | null;
  host: string | null; path: string | null; blocked: boolean; suspicious: boolean;
}

export interface RollupRow {
  ip: string; asn: string | null; asnDesc: string | null; country: string | null;
  action: string | null; source: string | null; ruleId: string | null; ruleDesc: string | null;
  host: string | null; path: string; n: number; blocked: number; suspicious: number;
}

/** Teto de combinações distintas por arquivo (um dia inteiro) — acima disso, descarta as menos
 *  frequentes. Numa zona muito barulhenta, a maioria dos eventos repete o mesmo (ip, ação, regra, path),
 *  então isso raramente é atingido antes de cobrir o que importa para o grafo. */
const MAX_ROWS_PER_DAY = 6000;

export const dayKey = (iso: string) => iso.slice(0, 10); // "YYYY-MM-DD"

const rowKey = (r: { ip: string; asn: string | null; action: string | null; source: string | null; ruleId: string | null; host: string | null; path: string }) =>
  `${r.ip}\u0001${r.asn ?? ""}\u0001${r.action ?? ""}\u0001${r.source ?? ""}\u0001${r.ruleId ?? ""}\u0001${r.host ?? ""}\u0001${r.path}`;

/** Agrupa os eventos de um único ciclo de sincronização por dia UTC e pela mesma chave que o grafo usa. */
export function aggregateEvents(events: RollupEvent[]): Map<string, RollupRow[]> {
  const byDay = new Map<string, Map<string, RollupRow>>();
  for (const e of events) {
    if (!e.ip) continue;
    const dk = dayKey(e.datetime);
    let bucket = byDay.get(dk);
    if (!bucket) { bucket = new Map(); byDay.set(dk, bucket); }
    const path = normPath(e.path);
    const base = { ip: e.ip, asn: e.asn, action: e.action, source: e.source, ruleId: e.ruleId, host: e.host, path };
    const k = rowKey(base);
    const cur = bucket.get(k) ?? { ...base, asnDesc: e.asnDesc, country: e.country, ruleDesc: e.ruleDesc, n: 0, blocked: 0, suspicious: 0 };
    cur.n++;
    if (e.blocked) cur.blocked++;
    if (e.suspicious) cur.suspicious++;
    if (!cur.asnDesc && e.asnDesc) cur.asnDesc = e.asnDesc;
    if (!cur.country && e.country) cur.country = e.country;
    if (!cur.ruleDesc && e.ruleDesc) cur.ruleDesc = e.ruleDesc;
    bucket.set(k, cur);
  }
  const out = new Map<string, RollupRow[]>();
  for (const [dk, bucket] of byDay) out.set(dk, [...bucket.values()]);
  return out;
}

/** Mescla linhas novas (de um ciclo) com o que já estava salvo, somando por chave; corta as menos
 *  frequentes se passar do teto, pra não deixar o arquivo crescer sem limite numa zona muito barulhenta. */
export function mergeRollup(existing: RollupRow[], incoming: RollupRow[]): RollupRow[] {
  const map = new Map<string, RollupRow>();
  for (const r of existing) map.set(rowKey(r), { ...r });
  for (const r of incoming) {
    const k = rowKey(r);
    const cur = map.get(k);
    if (!cur) { map.set(k, { ...r }); continue; }
    cur.n += r.n; cur.blocked += r.blocked; cur.suspicious += r.suspicious;
    if (!cur.asnDesc && r.asnDesc) cur.asnDesc = r.asnDesc;
    if (!cur.country && r.country) cur.country = r.country;
    if (!cur.ruleDesc && r.ruleDesc) cur.ruleDesc = r.ruleDesc;
  }
  let rows = [...map.values()];
  if (rows.length > MAX_ROWS_PER_DAY) rows = rows.sort((a, b) => b.n - a.n).slice(0, MAX_ROWS_PER_DAY);
  return rows;
}

/** Dias UTC ("YYYY-MM-DD") entre from e to (epoch ms), inclusive. */
export function dayRange(fromMs: number, toMs: number): string[] {
  const out: string[] = [];
  const start = Math.floor(fromMs / 86_400_000) * 86_400_000;
  for (let t = start; t <= toMs; t += 86_400_000) out.push(dayKey(new Date(t).toISOString()));
  return out;
}

const r2Key = (zoneId: string, dk: string) => `rollup/${zoneId}/${dk}.json`;

async function readRollupDay(env: Env, zoneId: string, dk: string): Promise<RollupRow[] | null> {
  if (!env.REPORTS) return null;
  const obj = await env.REPORTS.get(r2Key(zoneId, dk)).catch(() => null);
  if (!obj) return null;
  try { return JSON.parse(await obj.text()) as RollupRow[]; } catch { return null; }
}

/** Grava o rollup deste ciclo, mesclado com o que já tinha naquele(s) dia(s). Nunca lança: falha
 *  silenciosamente (é só uma otimização de leitura, não pode derrubar a ingestão de eventos). */
export async function writeRollup(env: Env, zoneId: string, byDay: Map<string, RollupRow[]>): Promise<number> {
  if (!env.REPORTS || !byDay.size) return 0;
  let written = 0;
  for (const [dk, rows] of byDay) {
    try {
      const existing = await readRollupDay(env, zoneId, dk);
      const merged = mergeRollup(existing ?? [], rows);
      await env.REPORTS.put(r2Key(zoneId, dk), JSON.stringify(merged), { httpMetadata: { contentType: "application/json" } });
      written++;
    } catch (e) { console.error(`writeRollup ${zoneId}/${dk}:`, (e as Error).message); }
  }
  return written;
}

// Janela máxima (em dias) que vale a pena buscar do rollup — acima disso, menos GETs ao R2 cobrindo a
// janela toda do que simplesmente ir direto no SQL (e essas janelas longas já têm cache de resposta de
// 5 min e o guard de custo estimado do guardReport).
const MAX_DAYS = 10;

/** Lê e soma o rollup de todos os dias do intervalo. Retorna null (cai pro SQL ao vivo) se o R2 não
 *  estiver configurado, a janela for longa demais, ou faltar QUALQUER dia — nunca serve número parcial
 *  silenciosamente. */
export async function readRollupRange(env: Env, zoneId: string, fromMs: number, toMs: number): Promise<RollupRow[] | null> {
  if (!env.REPORTS) return null;
  const days = dayRange(fromMs, toMs);
  if (!days.length || days.length > MAX_DAYS) return null;
  const perDay = await Promise.all(days.map((dk) => readRollupDay(env, zoneId, dk)));
  if (perDay.some((r) => r === null)) return null;
  let merged: RollupRow[] = [];
  for (const rows of perDay as RollupRow[][]) merged = mergeRollup(merged, rows);
  return merged;
}
