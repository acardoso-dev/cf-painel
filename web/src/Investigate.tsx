import { useEffect, useState } from "react";
import { Badge, Banner, Button, Empty, Grid, Input, LayerCard, Link, Text } from "@cloudflare/kumo";
import { ArrowSquareOutIcon, MagnifyingGlassIcon, ShieldWarningIcon, UserFocusIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, qs, labelHours } from "./lib";
import { ActionBadge, BarList, DataTable, ErrorBanner, IpLink, Kpi, Loading, Mono, Section, pct, useApi } from "./ui";
import { ActionTimeline } from "./charts";

interface IpData {
  ip: string; hours: number; bucket: "hour" | "day"; allowlisted: boolean;
  summary: { events: number; mitigated: number; first: string | null; last: string | null; countries: string | null; asn: string | null; asn_desc: string | null; suspicious: number; exposed: number; paths: number; login_events: number };
  byZone: { key: string; n: number }[]; byAction: { key: string; n: number }[];
  timeline: { bucket: string; action: string; n: number }[];
  paths: { key: string; n: number; label?: string }[];
  rules: { key: string; n: number; label: string; source: string }[];
  uas: { key: string; n: number }[]; hosts: { key: string; n: number }[];
  techniques: { id: string; name?: string; tactic?: string; n: number }[];
  relatedAsn: { key: string; n: number; country: string }[];
  events: any[];
}

const INTEL = (ip: string) => [
  { name: "AbuseIPDB", url: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}` },
  { name: "VirusTotal", url: `https://www.virustotal.com/gui/ip-address/${encodeURIComponent(ip)}` },
  { name: "GreyNoise", url: `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}` },
  { name: "Shodan", url: `https://www.shodan.io/host/${encodeURIComponent(ip)}` },
  { name: "Cloudflare Radar", url: `https://radar.cloudflare.com/ip/${encodeURIComponent(ip)}` },
];

export function Investigate({ ip, setIp, hours, dark }: { ip: string; setIp: (ip: string) => void; hours: number; dark: boolean }) {
  const [draft, setDraft] = useState(ip);
  useEffect(() => setDraft(ip), [ip]);

  return (
    <div className="flex flex-col gap-4">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); setIp(draft.trim()); }}>
        <div className="w-80">
          <Input size="sm" className="w-full" aria-label="IP sob investigação" placeholder="IP sob investigação (IPv4 ou IPv6)"
            value={draft} onChange={(e) => setDraft(e.target.value)} />
        </div>
        <Button type="submit" size="sm" variant="primary" icon={<MagnifyingGlassIcon />}>Investigar</Button>
        <Text variant="secondary" size="xs">A busca cruza todos os domínios do painel nas últimas {labelHours(hours)}.</Text>
      </form>
      {ip ? <IpView key={`${ip}-${hours}`} ip={ip} hours={hours} dark={dark} onInvestigate={setIp} /> : (
        <LayerCard>
          <Empty icon={<UserFocusIcon size={44} />} title="Nenhum IP selecionado"
            description="Digite um IP ou clique em qualquer IP nas abas Visão geral, Eventos ou Hunting para abrir a investigação." />
        </LayerCard>
      )}
    </div>
  );
}

function IpView({ ip, hours, dark, onInvestigate }: { ip: string; hours: number; dark: boolean; onInvestigate: (ip: string) => void }) {
  const { data, error, loading } = useApi(() => api<IpData>(`/api/ip/${encodeURIComponent(ip)}${qs({ hours })}`), [ip, hours]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  const s = data.summary;

  return (
    <div className="flex flex-col gap-4">
      <LayerCard>
        <LayerCard.Primary>
          <div className="flex w-full flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Text variant="heading" size="lg" as="h2"><Mono className="text-xl">{ip}</Mono></Text>
              {data.allowlisted && <Badge variant="green">allowlist</Badge>}
              {s.exposed > 0 && <Badge variant="red">resposta 2xx a requisição suspeita</Badge>}
            </div>
            <Text variant="secondary" size="sm">
              {s.countries || "—"} · {s.asn ? `AS${s.asn} ${s.asn_desc || ""}` : "ASN desconhecido"} · primeiro {fmtDt(s.first)} · último {fmtDt(s.last)}
            </Text>
          </div>
          <div className="flex flex-wrap gap-3">
            {INTEL(ip).map((x) => (
              <Link key={x.name} href={x.url} target="_blank" rel="noopener noreferrer">
                <span className="inline-flex items-center gap-1 text-sm">{x.name}<ArrowSquareOutIcon size={12} /></span>
              </Link>
            ))}
          </div>
          </div>
        </LayerCard.Primary>
      </LayerCard>

      {!s.events ? (
        <Banner variant="secondary" icon={<ShieldWarningIcon weight="fill" />} title="Sem eventos de segurança"
          description="Este IP não acionou nenhum produto de segurança nos domínios do painel no período escolhido." />
      ) : (
        <>
          <Grid variant="4up" gap="sm">
            <Kpi label="Eventos de segurança" value={fmtN(s.events)} sub={`${fmtN(s.paths)} paths distintos`} />
            <Kpi label="Mitigados" value={pct(s.mitigated, s.events)} sub={`${fmtN(s.mitigated)} bloqueios/desafios`} />
            <Kpi label="Com sinal de ataque" value={fmtN(s.suspicious)} sub={`${fmtN(s.exposed)} com origem 2xx`} />
            <Kpi label="Em caminhos de login" value={fmtN(s.login_events)} sub="possível força bruta (T1110)" />
          </Grid>

          {data.techniques.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <Text variant="secondary" size="sm">MITRE ATT&CK:</Text>
              {data.techniques.map((t) => <Badge key={t.id} variant="orange">{t.id} {t.name} · {fmtN(t.n)}</Badge>)}
            </div>
          )}

          <Section title="Linha do tempo">
            <ActionTimeline timeline={data.timeline} bucket={data.bucket} hours={hours} dark={dark} height={220} />
          </Section>

          <Grid variant="3up" gap="sm">
            <BarList title="Domínios" rows={data.byZone} />
            <BarList title="Ações" rows={data.byAction} label={(r) => <ActionBadge action={r.key} />} />
            <BarList title="Hosts" rows={data.hosts} />
            <BarList title="Paths" rows={data.paths} label={(r) => <Mono>{r.key}</Mono>} sub={(r) => r.label || ""} />
            <BarList title="Regras" rows={data.rules} label={(r) => r.label} sub={(r) => r.source || ""} />
            <BarList title="User-agents" rows={data.uas} label={(r) => <span className="font-mono text-xs">{r.key || "(vazio)"}</span>} />
          </Grid>

          <Section title="Eventos (últimos 200)" flush>
            <DataTable
              search
              rows={data.events}
              cols={[
                { key: "datetime", label: "Quando", render: (r) => <span className="whitespace-nowrap">{fmtDt(r.datetime)}</span> },
                { key: "zone_name", label: "Domínio" },
                { key: "action", label: "Ação", render: (r) => <ActionBadge action={r.action} /> },
                { key: "source", label: "Produto" },
                { key: "uri", label: "Requisição", className: "max-w-[30rem] truncate", render: (r) => <Mono><span className="text-kumo-subtle">{r.method} </span>{r.host}{r.path}{r.query}</Mono>, text: (r) => `${r.host}${r.path}${r.query}` },
                { key: "rule", label: "Regra", className: "max-w-64 truncate", render: (r) => r.rule_description || r.description || r.rule_id || "—" },
                { key: "edge_status", label: "Status", num: true },
                { key: "mitre", label: "MITRE", render: (r) => r.mitre ? <Badge variant="outline">{r.mitre}</Badge> : null },
              ]}
            />
          </Section>
        </>
      )}

      {data.relatedAsn.length > 0 && (
        <Section title={`Outros IPs do mesmo ASN${s.asn ? ` (AS${s.asn})` : ""} com eventos`} flush>
          <DataTable
            rows={data.relatedAsn}
            onRow={(r) => onInvestigate(r.key)}
            cols={[
              { key: "key", label: "IP", render: (r) => <IpLink ip={r.key} onInvestigate={onInvestigate} /> },
              { key: "country", label: "País" },
              { key: "n", label: "Eventos", num: true, render: (r) => fmtN(r.n) },
            ]}
          />
        </Section>
      )}
    </div>
  );
}
