// Etiquetas de reputação automática (sem custo de API): saída do Tor, VPN/proxy e nuvem/hosting.
import { useEffect, useState } from "react";
import { Badge } from "@cloudflare/kumo";
import { api } from "./lib";
import { tr } from "./i18n";

export interface Rep { ip: string; category: "cloud" | "vpn" | "tor" | null; tor: boolean; asn: string | null; asnName: string | null }

/** Busca a reputação de uma lista de IPs de uma vez (até 50). */
export function useReputation(ips: string[]): Map<string, Rep> {
  const [map, setMap] = useState<Map<string, Rep>>(new Map());
  const key = ips.slice(0, 50).join(",");
  useEffect(() => {
    if (!key) return;
    let live = true;
    api<{ items: Rep[] }>(`/api/reputation?ips=${encodeURIComponent(key)}`)
      .then((r) => { if (live) setMap(new Map(r.items.map((x) => [x.ip, x]))); }).catch(() => {});
    return () => { live = false; };
  }, [key]);
  return map;
}

const LABEL = { tor: tr("Saída Tor"), vpn: tr("VPN/proxy"), cloud: tr("Nuvem/hosting") } as const;
const VARIANT = { tor: "red", vpn: "orange", cloud: "warning" } as const;

export function RepBadge({ rep }: { rep?: Rep }) {
  if (!rep?.category) return <span className="text-kumo-subtle">—</span>;
  return <span title={rep.asnName || undefined}><Badge variant={VARIANT[rep.category]}>{LABEL[rep.category]}</Badge></span>;
}

/** Linha de reputação de um único IP (cabeçalho da investigação). */
export function RepLine({ ip }: { ip: string }) {
  const rep = useReputation(ip ? [ip] : []).get(ip);
  if (!rep?.category) return null;
  return (
    <div className="flex items-center gap-2 text-sm">
      <RepBadge rep={rep} />
      <span className="text-kumo-subtle">{rep.tor ? tr("Este IP está na lista pública de saída do Tor.") : tr("Pelo nome do ASN, a origem parece infraestrutura, não um usuário final.")}</span>
    </div>
  );
}
