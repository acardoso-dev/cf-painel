// Aparência dos relatórios: logo (R2, privado) e fonte do Google Fonts.
//  - Logo: só PNG ou JPEG, até 2 MB, conferido pelos primeiros bytes do arquivo (não pelo que o navegador diz) e
//    testado de verdade ao embutir num PDF. SVG e WEBP ficam de fora (SVG sem sanitização rígida abre XSS; o pdf-lib não lê WEBP).
//  - Fonte: só o nome da família é salvo. O arquivo TTF é baixado do Google Fonts na hora de gerar o PDF e fica em cache
//    (R2 ou Cache API). Não há fonte empacotada no código; se o download falhar, o PDF sai em Helvetica.

import { PDFDocument } from "pdf-lib";
import type { Env } from "./env";
import { tr } from "./i18n";
import { audit } from "./write";
import type { Principal } from "./authz";
import { deleteFile, getRow, logoKey, requireStorage, saveFile, sha256Hex, storageReady, type FileRow } from "./storage";

export const MAX_LOGO_BYTES = 2 * 1024 * 1024;
export const FONT_CHOICES = ["Inter", "Roboto", "Open Sans", "Lato", "Poppins", "Source Sans 3", "Noto Sans", "Montserrat", "IBM Plex Sans", "Work Sans"];
const FONT_RE = /^[A-Za-z][A-Za-z0-9 ]{1,39}$/;
const WEIGHTS = [400, 700] as const;
const FONT_MAX_BYTES = 3 * 1024 * 1024;

export interface Logo { id: string; mime: string; size: number; sha256: string; updated_at: string; updated_by: string }
export interface FontCfg { family: string; weights: number[] }

async function cfgGet(env: Env, key: string): Promise<{ value: string; updated_at: string; updated_by: string } | null> {
  return env.DB.prepare("SELECT value, updated_at, updated_by FROM panel_config WHERE key = ?").bind(key).first<any>().catch(() => null);
}
async function cfgSet(env: Env, key: string, value: string | null, by: string) {
  if (value === null) { await env.DB.prepare("DELETE FROM panel_config WHERE key = ?").bind(key).run(); return; }
  await env.DB.prepare("INSERT INTO panel_config (key, value, updated_at, updated_by) VALUES (?,?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at, updated_by=excluded.updated_by")
    .bind(key, value, new Date().toISOString(), by).run();
}

// ---------------------------------------------------------------- logo

export function sniffImage(b: Uint8Array): { mime: "image/png" | "image/jpeg"; ext: "png" | "jpg" } | null {
  if (b.length > 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47 && b[4] === 0x0d && b[5] === 0x0a && b[6] === 0x1a && b[7] === 0x0a) return { mime: "image/png", ext: "png" };
  if (b.length > 4 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return { mime: "image/jpeg", ext: "jpg" };
  return null;
}

async function currentLogo(env: Env): Promise<Logo | null> {
  const r = await cfgGet(env, "branding_logo");
  if (!r) return null;
  try { return { ...JSON.parse(r.value), updated_at: r.updated_at, updated_by: r.updated_by }; } catch { return null; }
}

export async function brandingView(env: Env) {
  const logo = await currentLogo(env);
  const f = await currentFont(env);
  return {
    storage: storageReady(env),
    logo: logo && { mime: logo.mime, size: logo.size, sha256: logo.sha256, updated_at: logo.updated_at, updated_by: logo.updated_by },
    font: { family: f?.family ?? "", weights: f?.weights ?? [...WEIGHTS], choices: FONT_CHOICES },
    maxLogoBytes: MAX_LOGO_BYTES,
  };
}

export async function uploadLogo(env: Env, who: Principal, bytes: Uint8Array) {
  requireStorage(env);
  const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });
  if (!bytes.byteLength) throw bad(tr("Arquivo vazio."));
  if (bytes.byteLength > MAX_LOGO_BYTES) throw bad(tr("A logo passa de {0} MB.", [MAX_LOGO_BYTES / 1024 / 1024]), 413);
  const kind = sniffImage(bytes);
  if (!kind) throw bad(tr("Formato não aceito: envie PNG ou JPEG (SVG e WEBP não são aceitos)."), 415);
  // O arquivo precisa ser legível pelo gerador de PDF: evita guardar imagem corrompida ou com cabeçalho forjado.
  try {
    const doc = await PDFDocument.create();
    const img = kind.mime === "image/png" ? await doc.embedPng(bytes) : await doc.embedJpg(bytes);
    if (!img.width || !img.height || img.width > 8000 || img.height > 8000) throw new Error("dimensões");
  } catch { throw bad(tr("Imagem inválida ou corrompida.")); }

  const before = await currentLogo(env);
  const row = await saveFile(env, {
    kind: "logo", zoneId: "branding", key: logoKey(await sha256Hex(bytes), kind.ext),
    filename: `logo.${kind.ext}`, mime: kind.mime, bytes, by: who.email,
  });
  const logo: Logo = { id: row.id, mime: row.mime_type, size: row.size_bytes, sha256: row.sha256, updated_at: row.created_at, updated_by: who.email };
  await cfgSet(env, "branding_logo", JSON.stringify({ id: logo.id, mime: logo.mime, size: logo.size, sha256: logo.sha256 }), who.email);
  if (before) {
    const old = await getRow(env, before.id);
    if (old && old.id !== row.id) {
      // Mesma imagem reenviada = mesma chave no R2: só o metadado antigo sai, o objeto fica.
      if (old.r2_key === row.r2_key) await env.DB.prepare("DELETE FROM report_files WHERE id = ?").bind(old.id).run();
      else await deleteFile(env, old).catch(() => {});
    }
  }
  await audit(env, who, null, "config.branding_logo", "logo", before && { sha256: before.sha256, size: before.size }, { sha256: logo.sha256, size: logo.size, mime: logo.mime }, "ok");
  return brandingView(env);
}

export async function removeLogo(env: Env, who: Principal) {
  const before = await currentLogo(env);
  if (before) {
    const row = await getRow(env, before.id);
    if (row && env.REPORTS) await deleteFile(env, row);
    await cfgSet(env, "branding_logo", null, who.email);
    await audit(env, who, null, "config.branding_logo", "logo", { sha256: before.sha256, size: before.size }, null, "ok");
  }
  return brandingView(env);
}

/** Linha e objeto da logo atual (para a rota de pré-visualização). */
export async function logoRow(env: Env): Promise<FileRow | null> {
  const l = await currentLogo(env);
  return l ? getRow(env, l.id) : null;
}

/** Bytes da logo para embutir no PDF. Nunca lança: sem logo ou com erro, o PDF sai sem ela. */
export async function logoForPdf(env: Env): Promise<{ bytes: Uint8Array; mime: string } | null> {
  try {
    if (!env.REPORTS) return null;
    const row = await logoRow(env);
    if (!row) return null;
    const obj = await env.REPORTS.get(row.r2_key);
    if (!obj) return null;
    return { bytes: new Uint8Array(await obj.arrayBuffer()), mime: row.mime_type };
  } catch (e) { console.error("logo do relatório:", (e as Error).message); return null; }
}

// ---------------------------------------------------------------- fonte (Google Fonts)

async function currentFont(env: Env): Promise<FontCfg | null> {
  const r = await cfgGet(env, "branding_font");
  if (!r) return null;
  try { const j = JSON.parse(r.value); return FONT_RE.test(j.family) ? { family: j.family, weights: [...WEIGHTS] } : null; } catch { return null; }
}

const cssUrl = (family: string) => `https://fonts.googleapis.com/css2?family=${encodeURIComponent(family).replace(/%20/g, "+")}:wght@${WEIGHTS.join(";")}&display=swap`;
const slug = (family: string) => family.toLowerCase().replace(/[^a-z0-9]+/g, "-");

/** Pede o CSS ao Google Fonts. Sem User-Agent de navegador moderno, a resposta traz arquivos TTF (o pdf-lib não lê WOFF2). */
async function fontFileUrls(family: string): Promise<Map<number, string>> {
  const res = await fetch(cssUrl(family), { headers: { Accept: "text/css" } });
  if (!res.ok) throw new Error(`Google Fonts ${res.status}`);
  const css = await res.text();
  const out = new Map<number, string>();
  for (const block of css.split("@font-face").slice(1)) {
    const w = /font-weight:\s*(\d{3})/.exec(block)?.[1];
    const u = /src:\s*url\((https:\/\/fonts\.gstatic\.com\/[^)\s]+)\)\s*format\('(?:truetype|opentype)'\)/.exec(block)?.[1];
    if (w && u && !out.has(Number(w))) out.set(Number(w), u);
  }
  if (!out.has(400)) throw new Error("sem arquivo TTF");
  return out;
}

const mem = new Map<string, Uint8Array>();

async function fontBytes(env: Env, family: string, weight: number, urls?: Map<number, string>): Promise<Uint8Array> {
  const k = `${slug(family)}_${weight}`;
  const hit = mem.get(k);
  if (hit) return hit;
  const r2key = `branding/fonts/${k}.ttf`;
  const cacheReq = new Request(`https://font-cache.invalid/${k}`);
  let bytes: Uint8Array | null = null;
  if (env.REPORTS) { const o = await env.REPORTS.get(r2key).catch(() => null); if (o) bytes = new Uint8Array(await o.arrayBuffer()); }
  if (!bytes) { const c = await caches.default.match(cacheReq).catch(() => null); if (c) bytes = new Uint8Array(await c.arrayBuffer()); }
  if (!bytes) {
    const u = (urls ?? (await fontFileUrls(family))).get(weight);
    if (!u) throw new Error(`peso ${weight} indisponível`);
    const res = await fetch(u);
    if (!res.ok) throw new Error(`fonts.gstatic.com ${res.status}`);
    const buf = await res.arrayBuffer();
    if (buf.byteLength > FONT_MAX_BYTES || buf.byteLength < 1000) throw new Error("arquivo de fonte fora do esperado");
    bytes = new Uint8Array(buf);
    if (env.REPORTS) await env.REPORTS.put(r2key, bytes, { httpMetadata: { contentType: "font/ttf" } }).catch(() => {});
    else await caches.default.put(cacheReq, new Response(bytes, { headers: { "Cache-Control": "max-age=2592000" } })).catch(() => {});
  }
  mem.set(k, bytes);
  return bytes;
}

/** Valida o nome da fonte no Google Fonts (pede o CSS e um TTF) e salva só o nome da família. */
export async function setFont(env: Env, who: Principal, rawFamily: unknown) {
  const bad = (m: string, status = 400) => Object.assign(new Error(m), { status });
  const before = await currentFont(env);
  const family = String(rawFamily ?? "").trim().replace(/\s+/g, " ");
  if (!family) {
    await cfgSet(env, "branding_font", null, who.email);
    await audit(env, who, null, "config.branding_font", "font", before, null, "ok");
    return brandingView(env);
  }
  if (!FONT_RE.test(family)) throw bad(tr("Nome de fonte inválido."));
  try {
    const urls = await fontFileUrls(family);
    for (const w of WEIGHTS) if (!urls.has(w)) throw new Error(`peso ${w}`);
    await fontBytes(env, family, 400, urls); // baixa e deixa no cache, já testando o arquivo
    await fontBytes(env, family, 700, urls);
  } catch (e) {
    throw bad(tr("Não foi possível usar a fonte \"{0}\" do Google Fonts ({1}).", [family, (e as Error).message.slice(0, 80)]), 422);
  }
  await cfgSet(env, "branding_font", JSON.stringify({ family, weights: [...WEIGHTS] }), who.email);
  await audit(env, who, null, "config.branding_font", "font", before, { family, weights: [...WEIGHTS] }, "ok");
  return brandingView(env);
}

export interface PdfBrand {
  logo: { bytes: Uint8Array; mime: string } | null;
  font: { family: string; regular: Uint8Array; bold: Uint8Array } | null;
}

/** Logo e fonte para o gerador de PDF. Nunca lança: qualquer falha vira "sem logo" ou Helvetica. */
export async function loadBrand(env: Env): Promise<PdfBrand> {
  const logo = await logoForPdf(env);
  let font: PdfBrand["font"] = null;
  try {
    const f = await currentFont(env);
    if (f) {
      font = { family: f.family, regular: await fontBytes(env, f.family, 400), bold: await fontBytes(env, f.family, 700) };
    }
  } catch (e) { console.error("fonte do relatório (usando Helvetica):", (e as Error).message); }
  return { logo, font };
}

