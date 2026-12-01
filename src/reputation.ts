// Enriquecimento automático e sem custo de API: nós de saída do Tor (lista pública, cache de 6 h) + categoria do ASN (nuvem/VPN).

import type { Env } from "./env";
import { classifyAsn, parseTorList, type OriginCategory } from "../shared/reputation";

const TOR_URL = "https://check.torproject.org/torbulkexitlist";
let memo: { at: number; set: Set<string> } | null = null;

async function torSet(): Promise<Set<string>> {
  if (memo && Date.now() - memo.at < 6 * 3600_000) return memo.set;
  const cache = (caches as unknown as { default: Cache }).default;
  const key = new Request(TOR_URL);
  try {
    let res = await cache.match(key);
    if (!res) {
      const r = await fetch(TOR_URL, { cf: { cacheTtl: 6 * 3600 } } as RequestInit);
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      res = new Response(await r.text(), { headers: { "Cache-Control": "public, max-age=21600" } });
      await cache.put(key, res.clone());
    }
    memo = { at: Date.now(), set: parseTorList(await res.text()) };
  } catch {
    memo = { at: Date.now() - 5 * 3600_000, set: memo?.set ?? new Set() }; // falhou: tenta de novo em ~1 h, sem derrubar a tela
  }
  return memo.set;
}

export interface Reputation { ip: string; category: OriginCategory; tor: boolean; asn: string | null; asnName: string | null }

/** Reputação rápida de até 50 IPs (ASN vem dos eventos já coletados). */
export async function reputationFor(env: Env, ips: string[]): Promise<Reputation[]> {
  const list = [...new Set(ips.map((x) => x.trim()).filter(Boolean))].slice(0, 50);
  if (!list.length) return [];
  const rows = (await env.DB.prepare(
    `SELECT client_ip, client_asn, client_asn_desc FROM security_events WHERE client_ip IN (${list.map(() => "?").join(",")}) GROUP BY client_ip`,
  ).bind(...list).all<{ client_ip: string; client_asn: string | null; client_asn_desc: string | null }>()).results;
  const by = new Map(rows.map((r) => [r.client_ip, r]));
  const tor = await torSet();
  return list.map((ip) => {
    const r = by.get(ip);
    const isTor = tor.has(ip);
    return { ip, tor: isTor, category: isTor ? "tor" : classifyAsn(r?.client_asn_desc), asn: r?.client_asn ?? null, asnName: r?.client_asn_desc ?? null };
  });
}
