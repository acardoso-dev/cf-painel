// Decodificador de payloads: cadeia de URL/base64/hex/entidades/unicode, JWT, user-agent e CIDR. Tudo local, sem rede.

export interface DecodeStep { method: string; output: string }

const printable = (s: string) => s.length > 0 && !/[\x00-\x08\x0e-\x1f]/.test(s) && !s.includes("�");

function tryUrl(s: string) { if (!/%[0-9a-f]{2}/i.test(s)) return null; try { return decodeURIComponent(s.replace(/\+/g, " ")); } catch { return null; } }
function tryB64(s: string) {
  const t = s.trim().replace(/-/g, "+").replace(/_/g, "/");
  if (t.length < 8 || t.length % 4 === 1 || !/^[A-Za-z0-9+/]+={0,2}$/.test(t)) return null;
  try {
    const bin = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
    const out = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(Uint8Array.from(bin, (c) => c.charCodeAt(0)));
    return printable(out) ? out : null;
  } catch { return null; }
}
function tryHex(s: string) {
  const t = s.replace(/\\x|0x|\s/gi, "");
  if (t.length < 6 || t.length % 2 || !/^[0-9a-f]+$/i.test(t)) return null;
  try {
    const out = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(Uint8Array.from(t.match(/../g)!.map((h) => parseInt(h, 16))));
    return printable(out) ? out : null;
  } catch { return null; }
}
function tryEntities(s: string) {
  if (!/&(#x?[0-9a-f]+|[a-z]+);/i.test(s)) return null;
  const named: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
  return s.replace(/&(#x([0-9a-f]+)|#(\d+)|([a-z]+));/gi, (m, _a, hx, dec, nm) =>
    hx ? String.fromCodePoint(parseInt(hx, 16)) : dec ? String.fromCodePoint(Number(dec)) : named[String(nm).toLowerCase()] ?? m);
}
function tryUnicode(s: string) {
  if (!/\\u[0-9a-f]{4}/i.test(s)) return null;
  return s.replace(/\\u([0-9a-f]{4})/gi, (_m, h) => String.fromCharCode(parseInt(h, 16)));
}

export function decodeChain(input: string, maxSteps = 8) {
  let cur = String(input).slice(0, 8000);
  const steps: DecodeStep[] = [];
  for (let i = 0; i < maxSteps; i++) {
    const tries: [string, string | null][] = [["URL", tryUrl(cur)], ["Entidades HTML", tryEntities(cur)], ["Unicode \\u", tryUnicode(cur)], ["Hex", tryHex(cur)], ["Base64", tryB64(cur)]];
    const hit = tries.find(([, v]) => v !== null && v !== cur);
    if (!hit) break;
    cur = hit[1]!; steps.push({ method: hit[0], output: cur.slice(0, 8000) });
  }
  return { input: String(input).slice(0, 8000), steps, result: cur };
}

export function decodeJwt(tok: string) {
  const p = tok.trim().split(".");
  if (p.length < 2) return null;
  const part = (x: string) => { const t = tryB64(x); if (!t) return null; try { return JSON.parse(t); } catch { return null; } };
  const header = part(p[0]), payload = part(p[1]);
  if (!header || !payload) return null;
  const exp = typeof payload.exp === "number" ? new Date(payload.exp * 1000).toISOString() : null;
  return { header, payload, exp, expired: exp ? Date.parse(exp) < Date.now() : null, alg: header.alg, note: header.alg === "none" ? "alg=none: token sem assinatura." : undefined };
}

export function parseUa(ua: string) {
  const s = String(ua || "");
  const os = /Windows NT ([\d.]+)/.exec(s)?.[0] ?? (/Android [\d.]+/.exec(s)?.[0] ?? (/iPhone|iPad/.test(s) ? "iOS" : /Mac OS X [\d_]+/.exec(s)?.[0]?.replace(/_/g, ".") ?? (/Linux/.test(s) ? "Linux" : null)));
  const br = /(Edg|Firefox|OPR|Chrome|Safari)\/([\d.]+)/.exec(s);
  const tool = /(curl|wget|python-requests|python-urllib|go-http-client|okhttp|nuclei|sqlmap|nikto|masscan|zgrab|httpx|gobuster|ffuf|dirbuster|libwww-perl|java)\/?([\d.]*)/i.exec(s);
  return { os, browser: br ? `${br[1] === "Edg" ? "Edge" : br[1] === "OPR" ? "Opera" : br[1]} ${br[2]}` : null, tool: tool ? `${tool[1]} ${tool[2]}`.trim() : null, bot: /bot|spider|crawl/i.test(s), empty: !s.trim() };
}

function ip4(s: string) { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s); if (!m) return null; const o = m.slice(1).map(Number); return o.some((n) => n > 255) ? null : ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3]; }
const toIp4 = (n: number) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");

export function cidrInfo(s: string) {
  const [a, bits] = s.trim().split("/");
  const n = ip4(a); const b = bits === undefined ? 32 : Number(bits);
  if (n === null || !Number.isInteger(b) || b < 0 || b > 32) return null;
  const mask = b === 0 ? 0 : (0xffffffff << (32 - b)) >>> 0;
  const net = (n & mask) >>> 0, bc = (net | (~mask >>> 0)) >>> 0;
  return { network: toIp4(net), broadcast: toIp4(bc), first: toIp4(b >= 31 ? net : net + 1), last: toIp4(b >= 31 ? bc : bc - 1), mask: toIp4(mask), size: 2 ** (32 - b), prefix: b };
}

export function ipInCidr(ip: string, cidr: string) {
  const n = ip4(ip), c = cidrInfo(cidr);
  if (n === null || !c) return false;
  return n >= ip4(c.network)! && n <= ip4(c.broadcast)!;
}

export function decodeAll(input: string) {
  const s = String(input || "").trim();
  return { chain: decodeChain(s), jwt: decodeJwt(s), ua: /Mozilla|\/\d|bot|curl/i.test(s) ? parseUa(s) : null, cidr: /^[\d.]+(\/\d+)?$/.test(s) ? cidrInfo(s) : null };
}
