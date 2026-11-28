import { Banner, Collapsible, LayerCard, Text } from "@cloudflare/kumo";
import { WarningIcon } from "@phosphor-icons/react";
import { api } from "./lib";
import { ErrorBanner, Loading, useApi } from "./ui";

const KEY_SETTINGS: [string, string][] = [
  ["ssl", "Modo SSL/TLS"], ["min_tls_version", "TLS mínimo"], ["tls_1_3", "TLS 1.3"], ["always_use_https", "Sempre HTTPS"],
  ["automatic_https_rewrites", "Automatic HTTPS Rewrites"], ["security_header", "HSTS"], ["security_level", "Security level"],
  ["browser_check", "Browser Integrity Check"], ["waf", "WAF (legado)"], ["challenge_ttl", "Challenge TTL"],
  ["opportunistic_encryption", "Opportunistic Encryption"], ["ip_geolocation", "IP Geolocation header"],
  ["email_obfuscation", "Email obfuscation"], ["hotlink_protection", "Hotlink protection"], ["0rtt", "0-RTT"],
];

const show = (v: unknown) => (typeof v === "object" ? JSON.stringify(v) : String(v));

function KV({ items }: { items: [string, unknown][] }) {
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-[240px_minmax(0,1fr)]">
      {items.map(([k, v]) => (
        <div key={k} className="contents">
          <dt><Text variant="secondary" size="sm">{k}</Text></dt>
          <dd className="break-words font-mono text-[13px]">{show(v)}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Settings({ zoneId }: { zoneId: string }) {
  const { data, error, loading } = useApi(() => api<{ id: string; value: unknown }[]>(`/api/zones/${zoneId}/settings`), [zoneId]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  if (!data.length) {
    return <Banner variant="alert" icon={<WarningIcon weight="fill" />} title="Nenhuma configuração sincronizada" description="Verifique a permissão Zone Settings:Read do token." />;
  }
  const map = new Map(data.map((s) => [s.id, s.value]));
  return (
    <div className="flex flex-col gap-4">
      <LayerCard>
        <LayerCard.Secondary>Configurações de segurança relevantes</LayerCard.Secondary>
        <LayerCard.Primary>
          <KV items={KEY_SETTINGS.filter(([k]) => map.has(k)).map(([k, label]) => [label, map.get(k)])} />
        </LayerCard.Primary>
      </LayerCard>
      <LayerCard>
        <LayerCard.Primary>
          <Collapsible.Root>
            <Collapsible.DefaultTrigger>{`Todas as configurações (${data.length})`}</Collapsible.DefaultTrigger>
            <Collapsible.DefaultPanel>
              <div className="pt-3"><KV items={data.map((s) => [s.id, s.value])} /></div>
            </Collapsible.DefaultPanel>
          </Collapsible.Root>
        </LayerCard.Primary>
      </LayerCard>
    </div>
  );
}
