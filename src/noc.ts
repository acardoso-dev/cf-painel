// NOC e abuso de login: séries por hora (pico de tráfego, 5xx) e detecção de credential stuffing / força bruta.
// Tudo via GraphQL Analytics (httpRequestsAdaptiveGroups); nenhuma escrita no D1.

import type { Env } from "./env";
import { httpGroups as q } from "./cf";
import { median } from "../shared/baseline";
import { notify, zoneLink } from "./alerts";
import { tr } from "./i18n";

const LOGIN_PATH = ["login", "signin", "sign-in", "auth", "xmlrpc", "token", "session", "wp-login"];


const windowFilter = (hours: number) => {
  const to = new Date(Date.now() - 60_000);
  return { from: new Date(to.getTime() - hours * 3600_000), to };
};

export type Verdict = "credential_stuffing" | "brute_force" | "volumetrico" | "normal";
export interface AuthPath { path: string; requests: number; ips: number; fail: number; failShare: number; topIp: { ip: string; n: number } | null; verdict: Verdict }

/** Classifica um conjunto de requisições POST em caminhos de autenticação. */
export function classify(requests: number, ips: number, failShare: number, topIpN: number): Verdict {
  const avg = ips ? requests / ips : 0;
  if (ips >= 25 && requests >= 100 && avg <= 6 && failShare >= 0.5) return "credential_stuffing";
  if (topIpN >= 30) return "brute_force";
  if (requests >= 1000) return "volumetrico";
  return "normal";
}

export async function authAbuseReport(env: Env, zoneId: string, hours = 6) {
  const { from, to } = windowFilter(Math.min(Math.max(hours, 1), 24));
  const pathOr = LOGIN_PATH.map((p) => ({ clientRequestPath_like: `%${p}%` }));
  const filter = {
    datetime_geq: from.toISOString(), datetime_leq: to.toISOString(), clientRequestHTTPMethodName: "POST", OR: pathOr,
  };
  const z = await q(env, zoneId, filter, `g: httpRequestsAdaptiveGroups(filter: $f, limit: 2000, orderBy: [count_DESC]) {
    count dimensions { clientIP clientRequestPath edgeResponseStatus originResponseStatus } }`);
  const rows: any[] = z.g ?? [];
  const byPath = new Map<string, { requests: number; fail: number; ips: Map<string, number> }>();
  for (const r of rows) {
    const d = r.dimensions, path = String(d.clientRequestPath);
    const o = byPath.get(path) ?? { requests: 0, fail: 0, ips: new Map() };
    o.requests += r.count;
    const st = Number(d.originResponseStatus) || Number(d.edgeResponseStatus);
    if (st === 401 || st === 403 || st === 429) o.fail += r.count;
    o.ips.set(d.clientIP, (o.ips.get(d.clientIP) ?? 0) + r.count);
    byPath.set(path, o);
  }
  const paths: AuthPath[] = [...byPath.entries()].map(([path, o]) => {
    const top = [...o.ips.entries()].sort((a, b) => b[1] - a[1])[0];
    const failShare = o.requests ? o.fail / o.requests : 0;
    return { path, requests: o.requests, ips: o.ips.size, fail: o.fail, failShare: Math.round(failShare * 100) / 100,
      topIp: top ? { ip: top[0], n: top[1] } : null, verdict: classify(o.requests, o.ips.size, failShare, top?.[1] ?? 0) };
  }).sort((a, b) => (a.verdict === "normal" ? 1 : 0) - (b.verdict === "normal" ? 1 : 0) || b.requests - a.requests).slice(0, 30);

  const topIps = new Map<string, number>();
  for (const o of byPath.values()) for (const [ip, n] of o.ips) topIps.set(ip, (topIps.get(ip) ?? 0) + n);
  return {
    window: { hours, from: filter.datetime_geq, to: filter.datetime_leq },
    truncated: rows.length >= 2000,
    paths,
    topIps: [...topIps.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([ip, n]) => ({ ip, n })),
  };
}

export interface NocSnapshot {
  series: { t: string; total: number; e5xx: number }[];
  last: { t: string; total: number; e5xx: number; rate5xx: number } | null;
  median: number;
  spike: boolean;
  highErrors: boolean;
}

export async function nocSnapshot(env: Env, zoneId: string): Promise<NocSnapshot> {
  const { from, to } = windowFilter(26);
  const z = await q(env, zoneId, { datetime_geq: from.toISOString(), datetime_leq: to.toISOString() },
    `g: httpRequestsAdaptiveGroups(filter: $f, limit: 5000, orderBy: [datetimeHour_ASC]) { count dimensions { datetimeHour edgeResponseStatus } }`);
  const acc = new Map<string, { total: number; e5xx: number }>();
  for (const r of z.g ?? []) {
    const t = r.dimensions.datetimeHour;
    const o = acc.get(t) ?? { total: 0, e5xx: 0 };
    o.total += r.count;
    if (r.dimensions.edgeResponseStatus >= 500) o.e5xx += r.count;
    acc.set(t, o);
  }
  const series = [...acc.entries()].map(([t, v]) => ({ t, ...v })).sort((a, b) => a.t.localeCompare(b.t));
  // a última hora cheia é a penúltima da lista (a última ainda está em andamento)
  const full = series.length >= 2 ? series[series.length - 2] : null;
  const base = series.slice(0, -2).map((s) => s.total).sort((a, b) => a - b);
  const med = median(base);
  const last = full ? { ...full, rate5xx: full.total ? full.e5xx / full.total : 0 } : null;
  return {
    series, last, median: med,
    spike: !!last && base.length >= 6 && last.total >= Math.max(500, 4 * med),
    highErrors: !!last && last.e5xx >= 50 && last.rate5xx >= 0.05,
  };
}

/** Cron horário: alerta de pico, 5xx alto e ataque de login. Máx. 3 consultas por zona. */
export async function runNocChecks(env: Env): Promise<void> {
  const zones = (await env.DB.prepare("SELECT id, name FROM zones WHERE status IS NOT 'imported' ORDER BY name LIMIT 6").all<{ id: string; name: string }>()).results;
  for (const z of zones) {
    try {
      const s = await nocSnapshot(env, z.id);
      const hour = s.last?.t ?? "";
      const perfUrl = zoneLink(z.name, "traffic", { sub: "perf" });
      const loginUrl = zoneLink(z.name, "traffic", { sub: "login" });
      if (s.spike && s.last) await notify(env, { type: "noc", dedupe: `noc:spike:${z.id}`, dedupeHours: 6,
        title: tr("Pico de tráfego em {0}", [z.name]),
        lines: [[tr("Zona"), z.name], [tr("Hora"), hour], [tr("Requisições"), String(s.last.total)], [tr("Mediana normal (últimas horas)"), String(s.median)],
          [tr("Quantas vezes a mediana"), s.median ? `${(s.last.total / s.median).toFixed(1)}×` : "—"]],
        url: perfUrl, linkLabel: tr("Ver desempenho e origem") });
      if (s.highErrors && s.last) await notify(env, { type: "noc", dedupe: `noc:5xx:${z.id}`, dedupeHours: 6,
        title: tr("Erros 5xx altos em {0}", [z.name]),
        lines: [[tr("Zona"), z.name], [tr("Hora"), hour], ["5xx", tr("{0} de {1} ({2}%)", [s.last.e5xx, s.last.total, Math.round(s.last.rate5xx * 100)])],
          [tr("Limiar de alerta"), tr("≥ 50 erros e ≥ 5% das requisições")]],
        url: perfUrl, linkLabel: tr("Ver desempenho e origem") });
      const a = await authAbuseReport(env, z.id, 3);
      for (const p of a.paths.filter((x) => x.verdict === "credential_stuffing" || x.verdict === "brute_force").slice(0, 2)) {
        await notify(env, { type: "noc", dedupe: `noc:auth:${z.id}:${p.path}`, dedupeHours: 6,
          title: `${p.verdict === "credential_stuffing" ? "Credential stuffing" : tr("Força bruta")} em ${z.name}${p.path}`,
          lines: [[tr("Zona"), z.name], [tr("Caminho"), p.path], [tr("Requisições (3h)"), String(p.requests)], ["IPs distintos", String(p.ips)], ["Falhas", `${Math.round(p.failShare * 100)}%`],
            [tr("IP mais ativo"), p.topIp ? `${p.topIp.ip} (${p.topIp.n})` : "—"],
            [tr("Veredito"), p.verdict === "credential_stuffing" ? tr("muitos IPs, poucas tentativas cada (típico de lista vazada)") : tr("um IP concentrando muitas tentativas")]],
          url: loginUrl, linkLabel: tr("Ver login e abuso") });
      }
    } catch (e) { console.error("noc:", z.name, (e as Error).message); }
  }
}
