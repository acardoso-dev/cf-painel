// Consumo e volumetria por domínio: quem consome banda, quem envia corpo grande e picos por hora.
// Só leitura (GraphQL Analytics, httpRequestsAdaptiveGroups); nada é gravado no D1.

import type { Env } from "./env";
import { graphql } from "./cf";
import { byteSpikes, flagVolume, type VolRow } from "../shared/volume";

const q = (env: Env, zoneId: string, filter: Record<string, unknown>, body: string) =>
  graphql<any>(env,
    `query($z: string, $f: ZoneHttpRequestsAdaptiveGroupsFilter_InputObject) { viewer { zones(filter: { zoneTag: $z }) { ${body} } } }`,
    { z: zoneId, f: filter }).then((d) => d?.viewer?.zones?.[0] ?? {});

const SUMS = "count sum { edgeResponseBytes edgeRequestBytes }";
const toRow = (key: string, r: any): VolRow => ({ key, requests: Number(r.count) || 0, respBytes: Number(r.sum?.edgeResponseBytes) || 0, reqBytes: Number(r.sum?.edgeRequestBytes) || 0 });

/** Em desenvolvimento local (sem token real) devolve dados fictícios, para ver a tela. */
const isDevFixture = (env: Env) => env.DEV_BYPASS_ACCESS === "true" && (!env.CF_API_TOKEN || /^token-local/.test(env.CF_API_TOKEN));

function fixture(hours: number) {
  const MB = 1048576, now = Math.floor(Date.now() / 3600_000) * 3600_000;
  const n = Math.min(hours, 48);
  const series = Array.from({ length: n }, (_, i) => {
    const t = new Date(now - (n - i) * 3600_000).toISOString();
    const base = 180 * MB + ((i * 37) % 60) * MB;
    return { t, requests: 9000 + (i * 131) % 2500, bytes: i === n - 3 ? base * 6 : base };
  });
  return {
    paths: [
      { host: "www.exemplo.com.br", path: "/downloads/catalogo-2026.pdf", requests: 4200, respBytes: 2900 * MB, reqBytes: 3 * MB },
      { host: "www.exemplo.com.br", path: "/api/produtos", requests: 61000, respBytes: 1800 * MB, reqBytes: 40 * MB },
      { host: "app.exemplo.com.br", path: "/upload", requests: 380, respBytes: 2 * MB, reqBytes: 640 * MB },
      { host: "www.exemplo.com.br", path: "/img/banner-home.webp", requests: 48000, respBytes: 900 * MB, reqBytes: 20 * MB },
      { host: "api.exemplo.com.br", path: "/v1/export", requests: 90, respBytes: 1500 * MB, reqBytes: 0.2 * MB },
    ],
    ips: [
      { ip: "203.0.113.45", asn: "64496", country: "RU", requests: 5200, respBytes: 3600 * MB, reqBytes: 6 * MB },
      { ip: "198.51.100.77", asn: "64511", country: "BR", requests: 310, respBytes: 40 * MB, reqBytes: 590 * MB },
      { ip: "192.0.2.15", asn: "64503", country: "CN", requests: 24000, respBytes: 700 * MB, reqBytes: 12 * MB },
      { ip: "198.51.100.9", asn: "64511", country: "BR", requests: 1200, respBytes: 90 * MB, reqBytes: 8 * MB },
    ],
    uploads: [
      { host: "app.exemplo.com.br", path: "/upload", method: "POST", ip: "198.51.100.77", requests: 310, respBytes: 1 * MB, reqBytes: 590 * MB },
      { host: "app.exemplo.com.br", path: "/upload", method: "POST", ip: "198.51.100.200", requests: 70, respBytes: 1 * MB, reqBytes: 50 * MB },
    ],
    series,
  };
}

export async function volumeReport(env: Env, zoneId: string, hours = 24) {
  hours = Math.min(Math.max(Math.floor(hours) || 24, 1), 168);
  const to = new Date(Date.now() - 60_000), from = new Date(to.getTime() - hours * 3600_000);
  const base = { datetime_geq: from.toISOString(), datetime_leq: to.toISOString(), requestSource: "eyeball" };

  let paths: { host: string; path: string; requests: number; respBytes: number; reqBytes: number }[];
  let ips: { ip: string; asn: string; country: string; requests: number; respBytes: number; reqBytes: number }[];
  let uploads: { host: string; path: string; method: string; ip: string; requests: number; respBytes: number; reqBytes: number }[];
  let series: { t: string; requests: number; bytes: number }[];
  let totals = { requests: 0, respBytes: 0, reqBytes: 0 };

  if (isDevFixture(env)) {
    const f = fixture(hours);
    ({ paths, ips, uploads, series } = f);
  } else {
    const [a, b, c, d, t] = await Promise.all([
      q(env, zoneId, base, `g: httpRequestsAdaptiveGroups(filter: $f, limit: 15, orderBy: [sum_edgeResponseBytes_DESC]) { ${SUMS} dimensions { clientRequestHTTPHost clientRequestPath } }`),
      q(env, zoneId, base, `g: httpRequestsAdaptiveGroups(filter: $f, limit: 15, orderBy: [sum_edgeResponseBytes_DESC]) { ${SUMS} dimensions { clientIP clientAsn clientCountryName } }`),
      q(env, zoneId, { ...base, OR: ["POST", "PUT", "PATCH"].map((m) => ({ clientRequestHTTPMethodName: m })) },
        `g: httpRequestsAdaptiveGroups(filter: $f, limit: 15, orderBy: [sum_edgeRequestBytes_DESC]) { ${SUMS} dimensions { clientRequestHTTPHost clientRequestPath clientRequestHTTPMethodName clientIP } }`),
      q(env, zoneId, base, `g: httpRequestsAdaptiveGroups(filter: $f, limit: 200, orderBy: [datetimeHour_ASC]) { count sum { edgeResponseBytes } dimensions { datetimeHour } }`),
      q(env, zoneId, base, `g: httpRequestsAdaptiveGroups(filter: $f, limit: 1) { ${SUMS} }`),
    ]);
    paths = (a.g ?? []).map((r: any) => ({ host: r.dimensions.clientRequestHTTPHost, path: r.dimensions.clientRequestPath, ...toRow("", r) }));
    ips = (b.g ?? []).map((r: any) => ({ ip: r.dimensions.clientIP, asn: String(r.dimensions.clientAsn ?? ""), country: r.dimensions.clientCountryName ?? "", ...toRow("", r) }));
    uploads = (c.g ?? []).map((r: any) => ({ host: r.dimensions.clientRequestHTTPHost, path: r.dimensions.clientRequestPath, method: r.dimensions.clientRequestHTTPMethodName, ip: r.dimensions.clientIP, ...toRow("", r) }));
    series = (d.g ?? []).map((r: any) => ({ t: r.dimensions.datetimeHour, requests: Number(r.count) || 0, bytes: Number(r.sum?.edgeResponseBytes) || 0 }));
    const tr0 = t.g?.[0];
    if (tr0) totals = { requests: Number(tr0.count) || 0, respBytes: Number(tr0.sum?.edgeResponseBytes) || 0, reqBytes: Number(tr0.sum?.edgeRequestBytes) || 0 };
  }
  if (!totals.respBytes) totals = { requests: series.reduce((s, x) => s + x.requests, 0), respBytes: series.reduce((s, x) => s + x.bytes, 0), reqBytes: paths.reduce((s, x) => s + x.reqBytes, 0) };

  const tag = <T extends { requests: number; respBytes: number; reqBytes: number }>(rows: T[]) =>
    flagVolume(rows.map((r) => ({ key: "", requests: r.requests, respBytes: r.respBytes, reqBytes: r.reqBytes })), totals.respBytes)
      .map((f, i) => ({ ...rows[i], respShare: f.respShare, avgResp: f.avgResp, avgReq: f.avgReq, flags: f.flags }));

  return {
    window: { hours, from: from.toISOString(), to: to.toISOString() },
    sampled: true,
    totals, paths: tag(paths), ips: tag(ips), uploads: tag(uploads), series,
    spikes: byteSpikes(series.map((s) => ({ t: s.t, bytes: s.bytes })), 3, isDevFixture(env) ? 1 : undefined),
  };
}
