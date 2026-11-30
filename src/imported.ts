// Zonas importadas por CSV (status 'imported'). Módulo sem dependências para as travas poderem consultá-lo sem ciclos.
import type { Env } from "./env";

export const IMPORTED = "imported";

let cache: { at: number; ids: Set<string> } | null = null;
export async function importedZoneIds(env: Env): Promise<Set<string>> {
  if (cache && Date.now() - cache.at < 30_000) return cache.ids;
  const r = await env.DB.prepare("SELECT id FROM zones WHERE status = ?").bind(IMPORTED).all<{ id: string }>().catch(() => ({ results: [] as { id: string }[] }));
  cache = { at: Date.now(), ids: new Set(r.results.map((x) => x.id)) };
  return cache.ids;
}
export const dropImportCache = () => { cache = null; };
export async function isImportedZone(env: Env, zoneId: string) { return (await importedZoneIds(env)).has(zoneId); }
