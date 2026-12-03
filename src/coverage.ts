// Mapa de cobertura / pontos cegos: cruza os registros DNS da zona (o que existe) com os eventos
// de segurança do período (o que o WAF efetivamente viu passar). Inspirado na ideia de "asset
// coverage graph" de ferramentas de pentest (ex.: ARTEX), mas construído do zero sobre os dados
// que já coletamos — sem copiar nada de lá.
//
// Três status por host:
//  - fora_do_proxy : registro DNS existe mas não está atrás do proxy da Cloudflare — o WAF nunca
//                     vê esse tráfego. É o ponto cego mais sério (o painel não protege o host).
//  - sem_eventos    : está atrás do proxy, mas não apareceu nenhum evento de segurança no período
//                     (sem tráfego suspeito, ou o host está inativo — vale checar).
//  - coberto        : apareceu no `security_events` no período.
// Hosts que aparecem em `security_events` mas não em `dns_records` (ex.: apex sem registro próprio,
// wildcard, registro removido) entram como "não declarado no DNS" — também um ponto a investigar.

import type { Env } from "./env";
import { FLAG, MITIGATION_ACTIONS, sqlList, THREAT_MASK } from "./hunting";
import { tr } from "./i18n";
import { clampInt } from "../shared/util";

const MIT = `e.action IN (${sqlList(MITIGATION_ACTIONS)})`;
const SUSP = `(COALESCE(e.hunt_flags,0) & ${THREAT_MASK}) > 0`;
const since = (hours: number) => new Date(Date.now() - hours * 3600_000).toISOString();

export type CoverageStatus = "fora_do_proxy" | "sem_eventos" | "coberto" | "nao_declarado";

export interface CoverageHost {
  host: string;
  status: CoverageStatus;
  proxied: boolean | null;    // null quando o host não tem registro DNS (status nao_declarado)
  type: string | null;
  events: number;
  suspicious: number;
  mitigated: number;
  last_seen: string | null;
}

export interface CoverageReport {
  zone_id: string;
  hours: number;
  totals: { declared: number; proxied: number; notProxied: number; covered: number; blind: number; undeclared: number };
  hosts: CoverageHost[];
}

/** Normaliza nome de host (DNS guarda minúsculo já, mas o apex pode vir com ou sem o nome da zona). */
const norm = (s: string) => String(s || "").trim().toLowerCase().replace(/\.$/, "");

export async function zoneCoverage(env: Env, zoneId: string, hoursRaw: number): Promise<CoverageReport> {
  const hours = clampInt(String(hoursRaw), 24, 1, 24 * 90);
  const db = env.DB;
  const [dns, ev] = await db.batch([
    db.prepare("SELECT name, type, proxied FROM dns_records WHERE zone_id = ? AND type IN ('A','AAAA','CNAME') ORDER BY name")
      .bind(zoneId),
    db.prepare(
      `SELECT e.host AS host, COUNT(*) AS n, SUM(${SUSP}) AS suspicious, SUM(${MIT}) AS mitigated, MAX(e.datetime) AS last
         FROM security_events e WHERE e.zone_id = ? AND e.datetime >= ? AND e.host IS NOT NULL
         GROUP BY e.host`,
    ).bind(zoneId, since(hours)),
  ]);

  const dnsRows = (dns.results as any[]) ?? [];
  const evRows = (ev.results as any[]) ?? [];
  const evByHost = new Map<string, { n: number; suspicious: number; mitigated: number; last: string | null }>();
  for (const r of evRows) evByHost.set(norm(r.host), { n: Number(r.n) || 0, suspicious: Number(r.suspicious) || 0, mitigated: Number(r.mitigated) || 0, last: r.last ?? null });

  const seenDns = new Set<string>();
  const hosts: CoverageHost[] = [];
  for (const r of dnsRows) {
    const h = norm(r.name);
    if (seenDns.has(h)) continue; // mesmo host pode ter A e AAAA; uma linha basta
    seenDns.add(h);
    const e = evByHost.get(h);
    const proxied = !!r.proxied;
    const status: CoverageStatus = !proxied ? "fora_do_proxy" : e && e.n > 0 ? "coberto" : "sem_eventos";
    hosts.push({
      host: h, status, proxied, type: r.type,
      events: e?.n ?? 0, suspicious: e?.suspicious ?? 0, mitigated: e?.mitigated ?? 0, last_seen: e?.last ?? null,
    });
  }
  // Hosts com evento mas sem registro DNS correspondente (apex implícito, registro removido etc.).
  for (const [h, e] of evByHost) {
    if (seenDns.has(h)) continue;
    hosts.push({ host: h, status: "nao_declarado", proxied: null, type: null, events: e.n, suspicious: e.suspicious, mitigated: e.mitigated, last_seen: e.last });
  }

  hosts.sort((a, b) => (b.suspicious - a.suspicious) || (b.events - a.events) || a.host.localeCompare(b.host));

  const totals = {
    declared: seenDns.size,
    proxied: hosts.filter((h) => h.proxied === true).length,
    notProxied: hosts.filter((h) => h.status === "fora_do_proxy").length,
    covered: hosts.filter((h) => h.status === "coberto").length,
    blind: hosts.filter((h) => h.status === "sem_eventos" || h.status === "fora_do_proxy").length,
    undeclared: hosts.filter((h) => h.status === "nao_declarado").length,
  };
  return { zone_id: zoneId, hours, totals, hosts };
}

export const COVERAGE_STATUS_LABEL: Record<CoverageStatus, string> = {
  fora_do_proxy: tr("Fora do proxy (WAF não vê)"),
  sem_eventos: tr("Sem eventos no período"),
  coberto: tr("Coberto"),
  nao_declarado: tr("Sem registro DNS"),
};
