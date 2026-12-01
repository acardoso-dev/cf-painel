// Classificação gratuita e instantânea (sem chamar API) do tipo de origem pelo nome do ASN.
// É uma heurística por palavras-chave: serve para priorizar a triagem, não como veredito.

export type OriginCategory = "cloud" | "vpn" | "tor" | null;

const CLOUD = /\b(amazon|aws|google (cloud|llc)|microsoft|azure|digitalocean|ovh|hetzner|linode|vultr|oracle|alibaba|tencent|contabo|leaseweb|scaleway|choopa|upcloud|rackspace|ionos|hostinger|godaddy|namecheap|kamatera|hosting|datacenter|data center|cloud|vps|servers?)\b/i;
const VPN = /\b(vpn|proxy|m247|nordvpn|expressvpn|mullvad|proton|surfshark|privateinternetaccess|private internet access|datacamp|cyberghost|ipvanish|anonymi[sz]|tunnel)\b/i;

/** Categoria da origem pelo nome do ASN (VPN/proxy tem prioridade sobre nuvem, pois muitos VPNs usam datacenter). */
export function classifyAsn(desc: string | null | undefined): Exclude<OriginCategory, "tor"> {
  const d = String(desc || "");
  if (!d) return null;
  if (VPN.test(d)) return "vpn";
  if (CLOUD.test(d)) return "cloud";
  return null;
}

/** Lê a lista de saída do Tor (um IP por linha). */
export function parseTorList(text: string): Set<string> {
  return new Set(text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#")));
}
