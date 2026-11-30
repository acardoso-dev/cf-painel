// Inventário confiável: IPs, faixas e ASNs da organização que não devem gerar incidente.

import type { Env } from "./env";
import type { Principal } from "./authz";
import { tr } from "./i18n";
import { audit } from "./write";
import { cidrRange, ip4, matchEntry, overlapsEntry, type TrustedEntry } from "../shared/trusted";
import { csvCell } from "./reports/index";

const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });
export const CATEGORIES = ["SD-WAN", "Escritório", "VPN", "Scanner interno", "Monitoramento", "Parceiro", "Outro"];
const MODES = ["skip", "downgrade"];

let cache: { at: number; list: (TrustedEntry & { expires_at?: string | null })[] } | null = null;
export const invalidateTrusted = () => { cache = null; };

/** Entradas ativas (D1 + HUNT_ALLOWLIST do wrangler/config), com cache de 60 s por isolate. */
export async function loadTrusted(env: Env): Promise<TrustedEntry[]> {
  if (cache && Date.now() - cache.at < 60_000) return cache.list;
  const now = new Date().toISOString();
  const rows = (await env.DB.prepare("SELECT id,type,value,category,name,mode FROM trusted WHERE expires_at IS NULL OR expires_at > ?").bind(now).all<any>()).results as TrustedEntry[];
  const cfg: TrustedEntry[] = (env.HUNT_ALLOWLIST ?? "").split(",").map((s) => s.trim()).filter(Boolean)
    .map((v, i) => ({ id: `cfg${i}`, type: v.includes("/") ? "cidr" : "ip", value: v, category: "Allowlist", name: "HUNT_ALLOWLIST", mode: "skip", source: "config" } as TrustedEntry));
  const list = [...rows, ...cfg];
  cache = { at: Date.now(), list };
  return list;
}

function clean(b: any) {
  const type = String(b.type || "");
  let value = String(b.value || "").trim();
  if (!["ip", "cidr", "asn"].includes(type)) throw bad(tr("Tipo inválido (ip, cidr ou asn)."));
  if (type === "asn") { value = value.toUpperCase().replace(/^AS/, ""); if (!/^\d{1,10}$/.test(value)) throw bad(tr("ASN inválido.")); value = `AS${value}`; }
  else if (type === "ip") { if (ip4(value) === null && !/^[0-9a-f:]+$/i.test(value)) throw bad(tr("IP inválido.")); }
  else {
    const r = cidrRange(value);
    if (!r || !value.includes("/")) throw bad(tr("Faixa CIDR inválida."));
    if (r[2] < 16) throw bad(tr("Faixa muito ampla: use /16 ou menor para não liberar a internet."));
  }
  const category = CATEGORIES.includes(String(b.category)) ? String(b.category) : "Outro";
  const mode = MODES.includes(String(b.mode)) ? String(b.mode) : "skip";
  const exp = b.expires_at ? new Date(String(b.expires_at)) : null;
  if (b.expires_at && isNaN(+exp!)) throw bad(tr("Data de validade inválida."));
  return { type, value, category, mode, name: String(b.name || "").trim().slice(0, 100) || null, owner: String(b.owner || "").trim().slice(0, 100) || null, expires_at: exp ? exp.toISOString() : null };
}

export async function listTrusted(env: Env) {
  const rows = (await env.DB.prepare("SELECT * FROM trusted ORDER BY created_at DESC LIMIT 500").all<any>()).results;
  const cfg = (await loadTrusted(env)).filter((e) => e.source === "config");
  const since = new Date(Date.now() - 7 * 86400_000).toISOString();
  const withHits = [] as any[];
  for (const r of rows) {
    let hits = 0;
    if (r.type === "asn") hits = (await env.DB.prepare("SELECT COUNT(*) AS n FROM security_events WHERE datetime >= ? AND client_asn = ?").bind(since, r.value.replace("AS", "")).first<{ n: number }>())?.n ?? 0;
    else if (r.type === "ip") hits = (await env.DB.prepare("SELECT COUNT(*) AS n FROM security_events WHERE datetime >= ? AND client_ip = ?").bind(since, r.value).first<{ n: number }>())?.n ?? 0;
    else {
      const rg = cidrRange(r.value)!;
      const pre = r.value.split("/")[0].split(".").slice(0, Math.max(1, Math.floor(rg[2] / 8))).join(".") + ".%";
      const c = (await env.DB.prepare("SELECT client_ip AS ip, COUNT(*) AS n FROM security_events WHERE datetime >= ? AND client_ip LIKE ? GROUP BY 1 LIMIT 2000").bind(since, pre).all<{ ip: string; n: number }>()).results;
      hits = c.filter((x) => matchEntry({ ...r }, x.ip)).reduce((s, x) => s + x.n, 0);
    }
    withHits.push({ ...r, hits, expired: !!r.expires_at && r.expires_at < new Date().toISOString() });
  }
  return { items: withHits, config: cfg.map((e) => ({ id: e.id, type: e.type, value: e.value, category: e.category, name: e.name, mode: e.mode, source: "config" })), categories: CATEGORIES };
}

export async function addTrusted(env: Env, who: Principal, body: any) {
  const c = clean(body);
  const dup = await env.DB.prepare("SELECT id FROM trusted WHERE type = ? AND value = ?").bind(c.type, c.value).first();
  if (dup) throw bad(tr("Essa entrada já existe."), 409);
  const r = await env.DB.prepare("INSERT INTO trusted (type,value,category,name,owner,mode,expires_at,created_at,created_by) VALUES (?,?,?,?,?,?,?,?,?)")
    .bind(c.type, c.value, c.category, c.name, c.owner, c.mode, c.expires_at, new Date().toISOString(), who.email).run();
  invalidateTrusted();
  await audit(env, who, null, "config.trusted_add", `${c.type}:${c.value}`, null, c, "ok");
  return { ok: true, id: r.meta.last_row_id };
}

export async function updateTrusted(env: Env, who: Principal, id: number, body: any) {
  const old = await env.DB.prepare("SELECT * FROM trusted WHERE id = ?").bind(id).first<any>();
  if (!old) throw bad(tr("Entrada não encontrada."), 404);
  const c = clean({ type: old.type, value: old.value, ...body });
  await env.DB.prepare("UPDATE trusted SET category=?, name=?, owner=?, mode=?, expires_at=? WHERE id=?").bind(c.category, c.name, c.owner, c.mode, c.expires_at, id).run();
  invalidateTrusted();
  await audit(env, who, null, "config.trusted_update", `${old.type}:${old.value}`, old, c, "ok");
  return { ok: true };
}

export async function deleteTrusted(env: Env, who: Principal, id: number) {
  const old = await env.DB.prepare("SELECT * FROM trusted WHERE id = ?").bind(id).first<any>();
  if (!old) throw bad(tr("Entrada não encontrada."), 404);
  await env.DB.prepare("DELETE FROM trusted WHERE id = ?").bind(id).run();
  invalidateTrusted();
  await audit(env, who, null, "config.trusted_delete", `${old.type}:${old.value}`, old, null, "ok");
  return { ok: true };
}

/** CSV: valor,categoria,nome,dono,modo,validade (tipo detectado: ASxxx, a.b.c.d/n ou IP). */
export async function importTrusted(env: Env, who: Principal, text: string) {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).slice(0, 300);
  let added = 0, skipped = 0; const errors: string[] = [];
  for (const l of lines) {
    const [value, category, name, owner, mode, expires] = l.split(",").map((s) => s.trim());
    if (/^valor$/i.test(value)) continue;
    const type = /^AS?\d+$/i.test(value) ? "asn" : value.includes("/") ? "cidr" : "ip";
    try { await addTrusted(env, who, { type, value, category, name, owner, mode, expires_at: expires || undefined }); added++; }
    catch (e) { skipped++; if (errors.length < 5) errors.push(`${value}: ${(e as Error).message}`); }
  }
  return { ok: true, added, skipped, errors };
}

export async function trustedCsv(env: Env) {
  const rows = (await env.DB.prepare("SELECT * FROM trusted ORDER BY category, value").all<any>()).results;
  return ["valor,categoria,nome,dono,modo,validade"].concat(rows.map((r) => [r.value, r.category, r.name, r.owner, r.mode, r.expires_at].map(csvCell).join(","))).join("\r\n") + "\r\n";
}

/** Impede bloquear/desafiar o que está no inventário (ex.: a própria SD-WAN). */
export async function assertNotTrusted(env: Env, target: string, value: string) {
  if (target !== "ip" && target !== "ip_range" && target !== "asn") return;
  const hit = (await loadTrusted(env)).find((e) => overlapsEntry(e, target as any, value));
  if (hit) throw bad(tr("{0} está no inventário confiável ({1}{2}). Remova a entrada antes de bloquear.", [value, hit.category, hit.name ? ` · ${hit.name}` : ""]));
}
