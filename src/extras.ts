// Dados extras da Cloudflare que o painel ainda não usava: consultas DNS, Turnstile e autenticação de e-mail.
// Só leitura. DNS e Turnstile usam GraphQL Analytics; e-mail lê os registros DNS já guardados no D1.
// Nomes de campos de DNS/Turnstile seguem a documentação pública e podem variar por plano: se a API recusar, a tela mostra a mensagem da Cloudflare.

import type { Env } from "./env";
import { getOne, graphql } from "./cf";
import { analyzeMailAuth } from "../shared/mailauth";

const isDevFixture = (env: Env) => env.DEV_BYPASS_ACCESS === "true" && (!env.CF_API_TOKEN || /^token-local/.test(env.CF_API_TOKEN));
const win = (hours: number) => {
  const to = new Date(Date.now() - 60_000);
  return { from: new Date(to.getTime() - hours * 3600_000).toISOString(), to: to.toISOString() };
};

// ---------------------------------------------------------------- DNS

export async function dnsQueries(env: Env, zoneId: string, hours = 24) {
  hours = Math.min(Math.max(Math.floor(hours) || 24, 1), 168);
  const { from, to } = win(hours);
  if (isDevFixture(env)) {
    return {
      window: { hours }, total: 184200,
      byCode: [{ key: "NOERROR", n: 171400 }, { key: "NXDOMAIN", n: 12100 }, { key: "SERVFAIL", n: 310 }, { key: "REFUSED", n: 390 }],
      byType: [{ key: "A", n: 120300 }, { key: "AAAA", n: 41200 }, { key: "MX", n: 9800 }, { key: "TXT", n: 7100 }, { key: "CNAME", n: 4200 }, { key: "ANY", n: 1600 }],
      topNames: [{ key: "www.exemplo.com.br", n: 90200 }, { key: "api.exemplo.com.br", n: 41000 }, { key: "exemplo.com.br", n: 28000 }, { key: "app.exemplo.com.br", n: 11000 }],
      nxdomain: [{ key: "admin.exemplo.com.br", n: 2100 }, { key: "dev.exemplo.com.br", n: 1900 }, { key: "vpn.exemplo.com.br", n: 1700 }, { key: "mail2.exemplo.com.br", n: 1600 }, { key: "staging.exemplo.com.br", n: 1400 }],
    };
  }
  const q = (dim: string, extra = "") => graphql<any>(env,
    `query($z: string) { viewer { zones(filter: { zoneTag: $z }) { g: dnsAnalyticsAdaptiveGroups(filter: { datetime_geq: "${from}", datetime_leq: "${to}"${extra} }, limit: 12, orderBy: [count_DESC]) { count dimensions { ${dim} } } } } }`,
    { z: zoneId }).then((d) => (d?.viewer?.zones?.[0]?.g ?? []).map((r: any) => ({ key: String(r.dimensions[dim] ?? ""), n: Number(r.count) || 0 })));
  const [byCode, byType, topNames, nxdomain] = await Promise.all([q("responseCode"), q("queryType"), q("queryName"), q("queryName", `, responseCode: "NXDOMAIN"`)]);
  return { window: { hours }, total: byCode.reduce((s: number, x: { n: number }) => s + x.n, 0), byCode, byType, topNames, nxdomain };
}

// ---------------------------------------------------------------- Turnstile (nível de conta)

export async function turnstileReport(env: Env, zoneId: string, hours = 24) {
  hours = Math.min(Math.max(Math.floor(hours) || 24, 1), 168);
  const { from, to } = win(hours);
  if (isDevFixture(env)) {
    return { window: { hours }, events: [{ key: "challenge_issued", n: 5400 }, { key: "challenge_solved", n: 4900 }, { key: "challenge_failed", n: 480 }, { key: "challenge_abandoned", n: 20 }], solveRate: 4900 / 5400 };
  }
  const zone = await getOne<any>(env, `/zones/${zoneId}`);
  const account = zone?.account?.id;
  if (!account || !/^[a-f0-9]{32}$/.test(account)) throw new Error("Não foi possível descobrir a conta da zona.");
  const d = await graphql<any>(env,
    `query($a: string!) { viewer { accounts(filter: { accountTag: $a }) { g: turnstileAdaptiveGroups(filter: { datetime_geq: "${from}", datetime_lt: "${to}" }, limit: 50, orderBy: [count_DESC]) { count dimensions { eventType } } } } }`,
    { a: account });
  const events = (d?.viewer?.accounts?.[0]?.g ?? []).map((r: any) => ({ key: String(r.dimensions.eventType), n: Number(r.count) || 0 }));
  const get = (k: string) => events.find((e: { key: string }) => e.key === k)?.n ?? 0;
  return { window: { hours }, events, solveRate: get("challenge_issued") ? get("challenge_solved") / get("challenge_issued") : null };
}

// ---------------------------------------------------------------- Autenticação de e-mail (SPF/DMARC/DKIM)

export async function mailAuthReport(env: Env, zoneId: string) {
  const z = await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>();
  if (!z) throw new Error("zona não encontrada");
  const rows = (await env.DB.prepare("SELECT type, name, content FROM dns_records WHERE zone_id = ? AND type IN ('TXT','MX','CNAME')").bind(zoneId).all<{ type: string; name: string; content: string }>()).results;
  return { zone: z.name, ...analyzeMailAuth(rows, z.name) };
}

