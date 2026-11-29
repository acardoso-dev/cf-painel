import { useState } from "react";
import { Banner, Button, Collapsible, LayerCard, Select, Switch, Text } from "@cloudflare/kumo";
import { WarningIcon } from "@phosphor-icons/react";
import { api } from "./lib";
import { ErrorBanner, Loading, useApi } from "./ui";
import { Change, Confirm, useCanWrite, useWrite, WriteHint } from "./write";
import { tr } from "./i18n";

const VALUE_PT: Record<string, string> = {
  essentially_off: tr("Praticamente desligado"), low: tr("Baixo"), medium: tr("Médio"), high: tr("Alto"), under_attack: "Under Attack",
  off: tr("Desligado"), on: tr("Ligado"), flexible: tr("Flexible (sem TLS até a origem)"), full: "Full", strict: "Full (strict)", zrt: tr("Ligado + 0-RTT"),
};
const AGE_PT: Record<string, string> = { "0": "0", "2592000": tr("30 dias"), "15552000": tr("180 dias"), "31536000": "1 ano" };
interface Hsts { enabled: boolean; max_age: number; include_subdomains: boolean; preload: boolean; nosniff: boolean }

const KEY_SETTINGS: [string, string][] = [
  ["ssl", "Modo SSL/TLS"], ["min_tls_version", tr("TLS mínimo")], ["tls_1_3", "TLS 1.3"], ["always_use_https", "Sempre HTTPS"],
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

function EditSettings({ zoneId, map, onDone }: { zoneId: string; map: Map<string, unknown>; onDone: () => void }) {
  const { catalog } = useCanWrite();
  const write = useWrite();
  const [pending, setPending] = useState<{ id: string; value: unknown } | null>(null);
  const [hsts, setHsts] = useState<Hsts | null>(null);
  if (!catalog) return null;
  const items = Object.entries(catalog.settings).filter(([id]) => map.has(id));
  const curHsts = ((map.get("security_header") as any)?.strict_transport_security || {}) as Hsts;
  const h = hsts || curHsts;
  const label = (id: string) => catalog.settings[id]?.label || id;
  const fmt = (id: string, v: unknown) => id === "security_header"
    ? (() => { const x = (v as any)?.strict_transport_security || v; return x?.enabled ? `${tr("ligado")}, ${AGE_PT[String(x.max_age)] || x.max_age}${x.include_subdomains ? tr(", subdomínios") : ""}${x.preload ? ", preload" : ""}` : tr("desligado"); })()
    : VALUE_PT[String(v)] || String(v);
  return (
    <LayerCard>
      <LayerCard.Secondary>{tr("Editar configurações de segurança")}</LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-col gap-4">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {items.filter(([, d]) => !d.hsts).map(([id, d]) => (
            <Select key={id} label={d.label} value={String(map.get(id))}
              items={Object.fromEntries(d.values!.map((v) => [v, VALUE_PT[v] || v]))}
              onValueChange={(v) => String(v) !== String(map.get(id)) && setPending({ id, value: String(v) })} />
          ))}
        </div>
        {map.has("security_header") && (
          <div className="flex flex-col gap-3 rounded-lg border border-kumo-hairline p-4">
            <Text bold>{tr("HSTS")}</Text>
            <div className="flex flex-wrap items-end gap-4">
              <Switch label={tr("Ligado")} checked={!!h.enabled} onCheckedChange={(on) => setHsts({ ...h, enabled: on })} />
              <Select label={tr("max-age")} className="w-36" value={String(h.max_age ?? 0)} items={AGE_PT}
                onValueChange={(v) => setHsts({ ...h, max_age: Number(v) })} />
              <Switch label={tr("Incluir subdomínios")} checked={!!h.include_subdomains} onCheckedChange={(on) => setHsts({ ...h, include_subdomains: on })} />
              <Switch label={tr("Preload")} checked={!!h.preload} onCheckedChange={(on) => setHsts({ ...h, preload: on })} />
              <Button size="sm" variant="secondary" disabled={!hsts} onClick={() => setPending({ id: "security_header", value: h })}>{tr("Aplicar HSTS")}</Button>
            </div>
            <Text variant="secondary" size="xs">{tr("HSTS com max-age longo é difícil de desfazer: navegadores lembram por todo o período. Ative só com HTTPS funcionando em todos os subdomínios.")}</Text>
          </div>
        )}
      </LayerCard.Primary>
      <Confirm open={!!pending} onOpenChange={(o) => { if (!o) setPending(null); }}
        title={tr("Alterar {0}?", [pending ? label(pending.id) : ""])}
        danger={!!pending && (catalog.settings[pending.id]?.risky || []).includes(String(pending.value))}
        onConfirm={async () => {
          if (!pending) return;
          await write(`/api/zones/${zoneId}/write/settings/${pending.id}`, "PATCH", { value: pending.value });
          setHsts(null); onDone();
        }}>
        {pending && <Change label={label(pending.id)} from={fmt(pending.id, map.get(pending.id))} to={fmt(pending.id, pending.value)} />}
        {pending?.id === "ssl" && pending.value === "strict" && <Text variant="secondary" size="sm">{tr("Exige certificado válido na origem; senão o site cai com erro 526.")}</Text>}
        {pending?.id === "ssl" && pending.value === "flexible" && <Text variant="secondary" size="sm">{tr("Flexible deixa o tráfego até a origem sem criptografia.")}</Text>}
        {pending?.id === "security_level" && pending.value === "under_attack" && <Text variant="secondary" size="sm">{tr("Todos os visitantes passam por um desafio de 5 s. Use só durante ataque.")}</Text>}
        {pending?.id === "min_tls_version" && pending.value === "1.3" && <Text variant="secondary" size="sm">{tr("Clientes antigos sem TLS 1.3 deixam de conectar.")}</Text>}
      </Confirm>
    </LayerCard>
  );
}

export function Settings({ zoneId }: { zoneId: string }) {
  const [reload, setReload] = useState(0);
  const { can } = useCanWrite();
  const { data, error, loading } = useApi(() => api<{ id: string; value: unknown }[]>(`/api/zones/${zoneId}/settings`), [zoneId, reload]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  if (!data.length) {
    return <Banner variant="alert" icon={<WarningIcon weight="fill" />} title={tr("Nenhuma configuração sincronizada")} description={tr("Verifique a permissão Zone Settings:Read do token.")} />;
  }
  const map = new Map(data.map((s) => [s.id, s.value]));
  return (
    <div className="flex flex-col gap-4">
      <WriteHint />
      {can && <EditSettings zoneId={zoneId} map={map} onDone={() => setReload((n) => n + 1)} />}
      <LayerCard>
        <LayerCard.Secondary>{tr("Configurações de segurança relevantes")}</LayerCard.Secondary>
        <LayerCard.Primary>
          <KV items={KEY_SETTINGS.filter(([k]) => map.has(k)).map(([k, label]) => [label, map.get(k)])} />
        </LayerCard.Primary>
      </LayerCard>
      <LayerCard>
        <LayerCard.Primary>
          <Collapsible.Root>
            <Collapsible.DefaultTrigger>{tr("Todas as configurações ({0})", [data.length])}</Collapsible.DefaultTrigger>
            <Collapsible.DefaultPanel>
              <div className="pt-3"><KV items={data.map((s) => [s.id, s.value])} /></div>
            </Collapsible.DefaultPanel>
          </Collapsible.Root>
        </LayerCard.Primary>
      </LayerCard>
    </div>
  );
}
