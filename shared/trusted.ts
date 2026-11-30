// Casamento de IP/CIDR/ASN com o inventário confiável (usado no Worker e na interface).

export interface TrustedEntry { id: number | string; type: "ip" | "cidr" | "asn"; value: string; category: string; name: string | null; mode: "skip" | "downgrade"; source?: string }

export function ip4(s: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.some((n) => n > 255) ? null : (((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3]);
}

export function cidrRange(c: string): [number, number, number] | null {
  const [a, b] = c.trim().split("/");
  const n = ip4(a); const bits = b === undefined ? 32 : Number(b);
  if (n === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  const net = (n & mask) >>> 0;
  return [net, (net | (~mask >>> 0)) >>> 0, bits];
}

const asnNum = (s: string | null | undefined) => String(s ?? "").replace(/^AS/i, "").trim();

/** O IP (ou ASN) pertence à entrada? */
export function matchEntry(e: TrustedEntry, ip?: string | null, asn?: string | number | null): boolean {
  if (e.type === "asn") return !!asn && asnNum(String(asn)) === asnNum(e.value);
  if (!ip) return false;
  if (e.type === "ip") return ip.trim().toLowerCase() === e.value.toLowerCase();
  const r = cidrRange(e.value), n = ip4(ip);
  return !!r && n !== null && n >= r[0] && n <= r[1];
}

export const findTrusted = (list: TrustedEntry[], ip?: string | null, asn?: string | number | null) =>
  list.find((e) => matchEntry(e, ip, asn));

/** Um alvo de regra (ip, faixa ou ASN) encosta em alguma entrada? */
export function overlapsEntry(e: TrustedEntry, target: "ip" | "ip_range" | "asn", value: string): boolean {
  if (target === "asn") return e.type === "asn" && asnNum(value) === asnNum(e.value);
  if (e.type === "asn") return false;
  if (target === "ip") return matchEntry(e, value);
  const t = cidrRange(value), r = e.type === "cidr" ? cidrRange(e.value) : (ip4(e.value) === null ? null : [ip4(e.value)!, ip4(e.value)!, 32] as [number, number, number]);
  return !!t && !!r && t[0] <= r[1] && r[0] <= t[1];
}
