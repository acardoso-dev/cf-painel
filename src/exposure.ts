// Exposição da origem e da superfície de ataque:
//  - estático (só D1): IP de origem aparecendo em registros sem proxy, SPF ou MX;
//  - ao vivo: CNAME órfão (DNS-over-HTTPS da Cloudflare) e serviços de terceiros que permitem takeover;
//  - Certificate Transparency (Cert Spotter): nomes que receberam certificado sem registro DNS conhecido.

import type { Env } from "./env";
import { notify, zoneLink } from "./alerts";
import { EXPECTED_UNPROXIED } from "./posture";
import { tr } from "./i18n";

export type Sev = "alta" | "média" | "baixa" | "info";
export interface Finding { key: string; sev: Sev; title: string; detail: string; host?: string; fix?: string }

const SEV_RANK: Record<Sev, number> = { alta: 0, média: 1, baixa: 2, info: 3 };

type Dns = { type: string; name: string; content: string; proxied: number };

// ---------------------------------------------------------------- IPv4 util

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const toInt = (ip: string) => { const m = V4.exec(ip); return m ? (((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4]) >>> 0 : null; };

export function isPrivateV4(ip: string) {
  const n = toInt(ip); if (n === null) return false;
  const inr = (base: string, bits: number) => { const b = toInt(base)!; const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0; return (n & mask) >>> 0 === (b & mask) >>> 0; };
  return inr("10.0.0.0", 8) || inr("172.16.0.0", 12) || inr("192.168.0.0", 16) || inr("127.0.0.0", 8) || inr("169.254.0.0", 16) || inr("100.64.0.0", 10);
}

export function v4InCidr(ip: string, cidr: string) {
  const [base, bitsS] = cidr.split("/");
  const n = toInt(ip), b = toInt(base); const bits = bitsS === undefined ? 32 : Number(bitsS);
  if (n === null || b === null || !(bits >= 0 && bits <= 32)) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return ((n & mask) >>> 0) === ((b & mask) >>> 0);
}

// ---------------------------------------------------------------- estático

/** Serviços cujo CNAME abandonado pode ser tomado por terceiros. */
const TAKEOVER_SERVICES: [RegExp, string][] = [
  [/\.github\.io$/, "GitHub Pages"], [/\.herokuapp\.com$|\.herokudns\.com$/, "Heroku"], [/\.azurewebsites\.net$/, "Azure App Service"],
  [/\.cloudapp\.azure\.com$|\.cloudapp\.net$/, "Azure"], [/\.trafficmanager\.net$/, "Azure Traffic Manager"], [/\.blob\.core\.windows\.net$/, "Azure Blob"],
  [/\.azureedge\.net$/, "Azure CDN"], [/\.s3[.-][a-z0-9-]*\.?amazonaws\.com$|\.s3\.amazonaws\.com$/, "AWS S3"], [/\.elasticbeanstalk\.com$/, "AWS Elastic Beanstalk"],
  [/\.cloudfront\.net$/, "AWS CloudFront"], [/\.fastly\.net$/, "Fastly"], [/\.netlify\.app$|\.netlify\.com$/, "Netlify"], [/\.vercel\.app$/, "Vercel"],
  [/\.surge\.sh$/, "Surge"], [/\.ghost\.io$/, "Ghost"], [/\.myshopify\.com$/, "Shopify"], [/\.zendesk\.com$/, "Zendesk"], [/\.statuspage\.io$/, "Statuspage"],
  [/\.readme\.io$/, "ReadMe"], [/\.bitbucket\.io$/, "Bitbucket"], [/\.wordpress\.com$/, "WordPress.com"], [/\.helpscoutdocs\.com$/, "Help Scout"],
  [/\.freshdesk\.com$/, "Freshdesk"], [/\.uservoice\.com$/, "UserVoice"], [/\.pages\.dev$/, "Cloudflare Pages"], [/\.workers\.dev$/, "Cloudflare Workers"],
];
export const serviceOf = (host: string) => TAKEOVER_SERVICES.find(([re]) => re.test(host))?.[1];

export async function staticFindings(env: Env, zoneId: string): Promise<Finding[]> {
  const z = await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>();
  const zone = (z?.name ?? "").toLowerCase();
  const recs = (await env.DB.prepare("SELECT type, name, content, proxied FROM dns_records WHERE zone_id = ?").bind(zoneId).all<Dns>()).results;
  const short = (n: string) => (zone && n.endsWith(`.${zone}`) ? n.slice(0, -zone.length - 1) : n);
  const out: Finding[] = [];

  const proxiedIps = new Set(recs.filter((r) => (r.type === "A") && r.proxied).map((r) => r.content));
  const aRecs = recs.filter((r) => r.type === "A");

  for (const r of aRecs) {
    if (r.proxied) continue;
    const expected = EXPECTED_UNPROXIED.test(short(r.name));
    const shared = proxiedIps.has(r.content);
    if (isPrivateV4(r.content)) {
      out.push({ key: `priv:${r.name}`, sev: "baixa", host: r.name, title: tr("IP privado em DNS público"),
        detail: tr("{0} aponta para {1}, que é um endereço interno.", [r.name, r.content]), fix: tr("Remova o registro ou mova para DNS interno: ele revela a topologia da rede.") });
    } else if (shared) {
      out.push({ key: `origin:${r.name}`, sev: "alta", host: r.name, title: tr("IP de origem exposto"),
        detail: tr("{0} (sem proxy) usa {1}, o mesmo IP de registros que estão atrás da Cloudflare. Qualquer um acessa a origem direto e ignora o WAF.", [r.name, r.content]),
        fix: tr("Ligue o proxy no registro ou troque o IP. Depois restrinja o firewall da origem aos IPs da Cloudflare.") });
    } else if (!expected) {
      out.push({ key: `unproxied:${r.name}`, sev: "média", host: r.name, title: tr("Registro sem proxy"),
        detail: tr("{0} aponta direto para {1}, sem passar pela Cloudflare.", [r.name, r.content]), fix: tr("Ligue o proxy se for um site ou API; deixe assim só para serviços que não são HTTP (e-mail, VPN).") });
    }
  }
  for (const r of recs.filter((x) => x.type === "AAAA" && !x.proxied && !EXPECTED_UNPROXIED.test(short(x.name)))) {
    out.push({ key: `unproxied:${r.name}`, sev: "média", host: r.name, title: tr("Registro IPv6 sem proxy"),
      detail: tr("{0} aponta direto para {1}.", [r.name, r.content]), fix: tr("Ligue o proxy se for um site ou API.") });
  }

  // SPF com ip4: que coincide com IP de origem de algum registro proxied
  for (const t of recs.filter((x) => x.type === "TXT" && /v=spf1/i.test(x.content))) {
    for (const m of String(t.content).matchAll(/ip4:([0-9./]+)/gi)) {
      const hit = [...proxiedIps].find((ip) => v4InCidr(ip, m[1]));
      if (hit) out.push({ key: `spf:${t.name}:${m[1]}`, sev: "alta", host: t.name, title: tr("SPF revela o IP da origem"),
        detail: tr("O SPF de {0} lista ip4:{1}, que inclui {2}, IP de origem de um registro atrás da Cloudflare.", [t.name, m[1], hit]),
        fix: tr("Envie o e-mail por um serviço dedicado (outro IP) ou use include: do provedor. IP público no SPF é fácil de achar.") });
    }
  }
  // MX apontando para nome da zona cujo A é IP de origem
  for (const mx of recs.filter((x) => x.type === "MX")) {
    const host = String(mx.content).replace(/\.$/, "").toLowerCase();
    for (const a of aRecs.filter((x) => x.name === host)) {
      if (proxiedIps.has(a.content)) out.push({ key: `mx:${host}`, sev: "alta", host,
        title: tr("MX revela o IP da origem"), detail: tr("O MX usa {0}, que resolve para {1}, o mesmo IP de um registro atrás da Cloudflare.", [host, a.content]),
        fix: "Hospede o e-mail em IP diferente do servidor web." });
    }
  }

  // CNAME para serviços de terceiros (checagem ao vivo confirma se está órfão)
  for (const r of recs.filter((x) => x.type === "CNAME")) {
    const t = String(r.content).replace(/\.$/, "").toLowerCase();
    const svc = serviceOf(t);
    if (svc) out.push({ key: `third:${r.name}`, sev: "info", host: r.name, title: tr("Aponta para {0}", [svc]),
      detail: tr("{0} → {1}. Se o recurso nesse serviço for apagado, outra pessoa pode registrá-lo e assumir o subdomínio.", [r.name, t]),
      fix: tr("Confirme que o recurso existe. Remova o CNAME quando o serviço for desativado.") });
  }
  return out.sort((a, b) => SEV_RANK[a.sev] - SEV_RANK[b.sev]);
}

// ---------------------------------------------------------------- ao vivo (DoH)

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/;

async function doh(env: Env, name: string): Promise<{ status: number; answers: number }> {
  env.METER?.tick("api");
  const r = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=A`, {
    headers: { Accept: "application/dns-json" }, signal: AbortSignal.timeout(4000),
  });
  if (!r.ok) throw new Error(`DoH ${r.status}`);
  const j = (await r.json()) as { Status: number; Answer?: unknown[] };
  return { status: j.Status, answers: j.Answer?.length ?? 0 };
}

/** CNAME cujo destino não resolve = órfão. No máximo `cap` consultas por execução. */
export async function liveFindings(env: Env, zoneId: string, cap = 20): Promise<{ findings: Finding[]; checked: number; skipped: number }> {
  const z = await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>();
  const zone = (z?.name ?? "").toLowerCase();
  const cn = (await env.DB.prepare("SELECT name, content FROM dns_records WHERE zone_id = ? AND type = 'CNAME'").bind(zoneId).all<{ name: string; content: string }>()).results;
  const targets = new Map<string, string[]>();     // destino → registros que apontam para ele
  for (const r of cn) {
    const t = String(r.content).replace(/\.$/, "").toLowerCase();
    if (!HOST_RE.test(t) || t === zone || t.endsWith(`.${zone}`)) continue;   // destinos dentro da própria zona não entram
    targets.set(t, [...(targets.get(t) ?? []), r.name]);
  }
  const findings: Finding[] = [];
  let checked = 0;
  const list = [...targets.entries()];
  for (const [t, names] of list.slice(0, cap)) {
    try {
      const r = await doh(env, t);
      checked++;
      if (r.status === 3) {
        const svc = serviceOf(t);
        for (const n of names) findings.push({
          key: `dangling:${n}`, sev: "alta", host: n, title: svc ? tr("CNAME órfão para {0}", [svc]) : tr("CNAME órfão"),
          detail: tr("{0} aponta para {1}, que não existe (NXDOMAIN).{2}", [n, t, svc ? ` Em ${svc}, outra conta pode registrar esse nome e controlar o subdomínio.` : ""]),
          fix: tr("Remova o registro ou recrie o recurso de destino."),
        });
      }
    } catch (e) { findings.push({ key: `dohfail:${t}`, sev: "info", host: names[0], title: tr("Consulta DNS falhou"), detail: `${t}: ${(e as Error).message}` }); }
  }
  return { findings, checked, skipped: Math.max(0, list.length - cap) };
}

// ---------------------------------------------------------------- Certificate Transparency

interface CtCert { id: string; dns_names?: string[]; not_before?: string; issuer?: { friendly_name?: string; name?: string } }

export async function ctScan(env: Env, zoneId: string, maxPages = 3): Promise<{ newNames: string[]; total: number; complete: boolean; error?: string }> {
  const z = await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>();
  const zone = (z?.name ?? "").toLowerCase();
  if (!zone) return { newNames: [], total: 0, complete: false, error: tr("zona desconhecida") };
  const st = await env.DB.prepare("SELECT last_id, complete FROM ct_state WHERE zone_id = ?").bind(zoneId).first<{ last_id: string | null; complete: number }>();
  const wasComplete = !!st?.complete;
  let after = st?.last_id ?? "";
  let complete = wasComplete;
  const known = new Set((await env.DB.prepare("SELECT name FROM ct_names WHERE zone_id = ?").bind(zoneId).all<{ name: string }>()).results.map((r) => r.name));
  const dnsNames = new Set((await env.DB.prepare("SELECT name FROM dns_records WHERE zone_id = ?").bind(zoneId).all<{ name: string }>()).results.map((r) => r.name.toLowerCase()));
  const hasDns = (n: string) => n.startsWith("*.") || dnsNames.has(n) || [...dnsNames].some((d) => d.startsWith("*.") && n.endsWith(d.slice(1)));
  const now = new Date().toISOString();
  const fresh: { name: string; issuer: string | null; nb: string | null; dns: number }[] = [];
  let error: string | undefined;

  try {
    for (let page = 0; page < maxPages; page++) {
      env.METER?.tick("api");
      const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(zone)}&include_subdomains=true&expand=dns_names&expand=issuer${after ? `&after=${encodeURIComponent(after)}` : ""}`;
      const r = await fetch(url, {
        headers: { Accept: "application/json", ...(env.CERTSPOTTER_API_KEY ? { Authorization: `Bearer ${env.CERTSPOTTER_API_KEY}` } : {}) },
        signal: AbortSignal.timeout(8000),
      });
      if (r.status === 429) throw new Error("limite de consultas do Cert Spotter (tente mais tarde ou defina CERTSPOTTER_API_KEY)");
      if (!r.ok) throw new Error(`Cert Spotter ${r.status}`);
      const certs = (await r.json()) as CtCert[];
      if (!Array.isArray(certs) || certs.length === 0) { complete = true; break; }
      for (const c of certs) {
        after = String(c.id);
        for (const raw of c.dns_names ?? []) {
          const n = String(raw).toLowerCase();
          if (!(n === zone || n.endsWith(`.${zone}`)) || known.has(n)) continue;
          known.add(n);
          fresh.push({ name: n, issuer: c.issuer?.friendly_name ?? c.issuer?.name ?? null, nb: c.not_before ?? null, dns: hasDns(n) ? 1 : 0 });
        }
      }
    }
  } catch (e) { error = (e as Error).message; }

  const stmts = fresh.map((f) => env.DB.prepare(
    "INSERT OR IGNORE INTO ct_names (zone_id, name, first_seen, issuer, not_before, has_dns) VALUES (?,?,?,?,?,?)",
  ).bind(zoneId, f.name, now, f.issuer, f.nb, f.dns));
  stmts.push(env.DB.prepare(
    `INSERT INTO ct_state (zone_id, last_id, complete, last_run, error) VALUES (?,?,?,?,?)
     ON CONFLICT(zone_id) DO UPDATE SET last_id = excluded.last_id, complete = excluded.complete, last_run = excluded.last_run, error = excluded.error`,
  ).bind(zoneId, after || null, complete ? 1 : 0, now, error ?? null));
  await env.DB.batch(stmts);

  // Só vira alerta depois que o histórico inteiro foi lido uma vez (antes disso tudo é "linha de base").
  const newNames = wasComplete ? fresh.filter((f) => !f.dns).map((f) => f.name) : [];
  return { newNames, total: known.size, complete, error };
}

// ---------------------------------------------------------------- varredura completa + alertas

async function zoneName(env: Env, zoneId: string) {
  return (await env.DB.prepare("SELECT name FROM zones WHERE id = ?").bind(zoneId).first<{ name: string }>())?.name ?? zoneId;
}

export async function scanZone(env: Env, zoneId: string, opts: { dohCap?: number; ctPages?: number } = {}) {
  const live = await liveFindings(env, zoneId, opts.dohCap ?? 20);
  const ct = await ctScan(env, zoneId, opts.ctPages ?? 3);
  const prev = await env.DB.prepare("SELECT findings FROM exposure_scan WHERE zone_id = ?").bind(zoneId).first<{ findings: string }>();
  let prevKeys = new Set<string>();
  try { prevKeys = new Set((JSON.parse(prev?.findings ?? "[]") as Finding[]).map((f) => f.key)); } catch { /* sem histórico */ }
  await env.DB.prepare(
    `INSERT INTO exposure_scan (zone_id, last_run, findings, error) VALUES (?,?,?,?)
     ON CONFLICT(zone_id) DO UPDATE SET last_run = excluded.last_run, findings = excluded.findings, error = excluded.error`,
  ).bind(zoneId, new Date().toISOString(), JSON.stringify(live.findings), ct.error ?? null).run();

  const name = await zoneName(env, zoneId);
  // achado ao vivo novo e grave
  for (const f of live.findings.filter((x) => x.sev === "alta" && !prevKeys.has(x.key))) {
    await notify(env, { type: "exposure", dedupe: `exposure:${zoneId}:${f.key}`, dedupeHours: 24 * 7,
      title: `${f.title}: ${f.host ?? name}`,
      lines: [
        [tr("Zona"), name], ...(f.host ? [[tr("Host"), f.host] as [string, string]] : []),
        [tr("Severidade"), f.sev], [tr("Detalhe"), f.detail], [tr("Correção"), f.fix ?? "—"],
      ],
      url: zoneLink(name, "posture"), linkLabel: tr("Ver postura") });
  }
  for (const n of ct.newNames.slice(0, 5)) {
    await notify(env, { type: "ct", dedupe: `ct:${zoneId}:${n}`, dedupeHours: 24 * 30,
      title: tr("Certificado novo para nome sem registro DNS: {0}", [n]),
      lines: [[tr("Zona"), name], [tr("Nome"), n], [tr("Por que importa"), tr("Alguém emitiu certificado para esse nome e ele não existe no seu DNS. Pode ser um subdomínio esquecido, um serviço de terceiros ou uso indevido.")]],
      url: zoneLink(name, "posture"), linkLabel: tr("Ver postura") });
  }
  return { live, ct };
}

/** Cron diário: todas as zonas, com tetos para caber nas 50 subrequests do plano gratuito. */
export async function scanAllZones(env: Env): Promise<string> {
  const zones = (await env.DB.prepare("SELECT id FROM zones WHERE status IS NOT 'imported' ORDER BY name LIMIT 8").all<{ id: string }>()).results;
  let n = 0;
  for (const z of zones) {
    try { await scanZone(env, z.id, { dohCap: Math.max(3, Math.floor(30 / Math.max(1, zones.length))), ctPages: 2 }); n++; }
    catch (e) { console.error("scanZone:", (e as Error).message); }
  }
  return `${n}/${zones.length} zonas`;
}

export async function exposureView(env: Env, zoneId: string) {
  const [stat, scan, ctState, ctNames] = await Promise.all([
    staticFindings(env, zoneId),
    env.DB.prepare("SELECT last_run, findings, error FROM exposure_scan WHERE zone_id = ?").bind(zoneId).first<{ last_run: string; findings: string; error: string | null }>().catch(() => null),
    env.DB.prepare("SELECT last_run, complete, error FROM ct_state WHERE zone_id = ?").bind(zoneId).first<any>().catch(() => null),
    env.DB.prepare("SELECT name, first_seen, issuer, not_before, has_dns FROM ct_names WHERE zone_id = ? ORDER BY first_seen DESC, name LIMIT 200").bind(zoneId).all<any>().then((r) => r.results).catch(() => []),
  ]);
  let live: Finding[] = [];
  try { live = JSON.parse(scan?.findings ?? "[]"); } catch { /* vazio */ }
  const findings = [...stat, ...live].sort((a, b) => SEV_RANK[a.sev] - SEV_RANK[b.sev]);
  return {
    findings,
    live: { last_run: scan?.last_run ?? null },
    ct: { last_run: ctState?.last_run ?? null, complete: !!ctState?.complete, error: ctState?.error ?? scan?.error ?? null, names: ctNames },
  };
}
