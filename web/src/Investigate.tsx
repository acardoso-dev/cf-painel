import { useEffect, useState } from "react";
import { Badge, Banner, Button, Empty, Grid, Input, LayerCard, Link, Text } from "@cloudflare/kumo";
import { ArrowSquareOutIcon, MagnifyingGlassIcon, ProhibitIcon, ShieldWarningIcon, UserFocusIcon } from "@phosphor-icons/react";
import { IpRuleDialog, useCanWrite } from "./write";
import { api, fmtDt, fmtN, qs, labelHours } from "./lib";
import { ActionBadge, BarList, DataTable, ErrorBanner, IpLink, Kpi, Loading, Mono, Section, pct, useApi } from "./ui";
import { ActionTimeline } from "./charts";
import { Timeline } from "./Timeline";
import { IntelCard } from "./IntelCard";
import { RepLine } from "./Reputation";
import { TrustedBadge } from "./Trusted";
import { tr } from "./i18n";

interface IpData {
  ip: string; hours: number; bucket: "hour" | "day";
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

export function Investigate({ ip, setIp, hours, dark, zoneId, zoneName }: { ip: string; setIp: (ip: string) => void; hours: number; dark: boolean; zoneId: string; zoneName: string }) {
  const [draft, setDraft] = useState(ip);
  useEffect(() => setDraft(ip), [ip]);

  return (
    <div className="flex flex-col gap-4">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); setIp(draft.trim()); }}>
        <div className="w-80">
          <Input size="sm" className="w-full" aria-label={tr("IP sob investigação")} placeholder={tr("IP sob investigação (IPv4 ou IPv6)")}
            value={draft} onChange={(e) => setDraft(e.target.value)} />
        </div>
        <Button type="submit" size="sm" variant="primary" icon={<MagnifyingGlassIcon />}>{tr("Investigar")}</Button>
        <Text variant="secondary" size="xs">{tr("A busca cruza todos os domínios do painel nas últimas")} {labelHours(hours)}.</Text>
      </form>
      {ip ? <IpView key={`${ip}-${hours}`} ip={ip} hours={hours} dark={dark} onInvestigate={setIp} zoneId={zoneId} zoneName={zoneName} /> : (
        <LayerCard>
          <Empty icon={<UserFocusIcon size={44} />} title={tr("Nenhum IP selecionado")}
            description={tr("Digite um IP ou clique em qualquer IP nas abas Visão geral, Eventos ou Hunting para abrir a investigação.")} />
        </LayerCard>
      )}
    </div>
  );
}

function IpView({ ip, hours, dark, onInvestigate, zoneId, zoneName }: { ip: string; hours: number; dark: boolean; onInvestigate: (ip: string) => void; zoneId: string; zoneName: string }) {
  const { can } = useCanWrite();
  const [block, setBlock] = useState(false);
  const [drawer, setDrawer] = useState(false);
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
              <TrustedBadge ip={data.ip} />
              {s.exposed > 0 && <Badge variant="red">{tr("resposta 2xx a requisição suspeita")}</Badge>}
            </div>
            <Text variant="secondary" size="sm">
              {s.countries || "—"} · {s.asn ? tr("AS{0} {1}", [s.asn, s.asn_desc || ""]) : "ASN desconhecido"} {tr("· primeiro")} {fmtDt(s.first)} {tr("· último")} {fmtDt(s.last)}
            </Text>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            {can && <Button size="sm" variant="destructive" icon={<ProhibitIcon />} onClick={() => setBlock(true)}>{tr("Bloquear em")} {zoneName}</Button>}
            <IpRuleDialog open={block} onOpenChange={setBlock} zoneId={zoneId} zoneName={zoneName}
              initial={{ target: "ip", value: ip, notes: tr("Investigação de IP") }} />
            {INTEL(ip).map((x) => (
              <Link key={x.name} href={x.url} target="_blank" rel="noopener noreferrer">
                <span className="inline-flex items-center gap-1 text-sm">{x.name}<ArrowSquareOutIcon size={12} /></span>
              </Link>
            ))}
          </div>
          </div>
        </LayerCard.Primary>
      </LayerCard>

      <RepLine ip={ip} />
      <IntelCard ip={ip} knownAsn={s.asn} />

      {!s.events ? (
        <Banner variant="secondary" icon={<ShieldWarningIcon weight="fill" />} title={tr("Sem eventos de segurança")}
          description={tr("Este IP não acionou nenhum produto de segurança nos domínios do painel no período escolhido.")} />
      ) : (
        <>
          <Grid variant="4up" gap="sm">
            <Kpi label={tr("Eventos de segurança")} value={fmtN(s.events)} sub={`${fmtN(s.paths)} paths distintos`} />
            <Kpi label={tr("Mitigados")} value={pct(s.mitigated, s.events)} sub={`${fmtN(s.mitigated)} bloqueios/desafios`} />
            <Kpi label={tr("Com sinal de ataque")} value={fmtN(s.suspicious)} sub={tr("{0} com origem 2xx", [fmtN(s.exposed)])} />
            <Kpi label={tr("Em caminhos de login")} value={fmtN(s.login_events)} sub={tr("possível força bruta (T1110)")} />
          </Grid>

          {data.techniques.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <Text variant="secondary" size="sm">{tr("MITRE ATT&CK:")}</Text>
              {data.techniques.map((t) => <Badge key={t.id} variant="orange">{t.id} {t.name} · {fmtN(t.n)}</Badge>)}
            </div>
          )}

          <Section title={tr("Linha do tempo")}>
            <ActionTimeline timeline={data.timeline} bucket={data.bucket} hours={hours} dark={dark} height={220} />
          </Section>

          <Grid variant="3up" gap="sm">
            <BarList title={tr("Domínios")} rows={data.byZone} />
            <BarList title={tr("Ações")} rows={data.byAction} label={(r) => <ActionBadge action={r.key} />} />
            <BarList title={tr("Hosts")} rows={data.hosts} />
            <BarList title={tr("Paths")} rows={data.paths} label={(r) => <Mono>{r.key}</Mono>} sub={(r) => r.label || ""} />
            <BarList title={tr("Regras")} rows={data.rules} label={(r) => r.label} sub={(r) => r.source || ""} />
            <BarList title={tr("User-agents")} rows={data.uas} label={(r) => <span className="font-mono text-xs">{r.key || "(vazio)"}</span>} />
          </Grid>

          <Section title={tr("Eventos (últimos 200)")} flush>
            <DataTable
              search
              rows={data.events}
              cols={[
                { key: "datetime", label: tr("Quando"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.datetime)}</span> },
                { key: "zone_name", label: tr("Domínio") },
                { key: "action", label: tr("Ação"), render: (r) => <ActionBadge action={r.action} /> },
                { key: "source", label: tr("Produto") },
                { key: "uri", label: tr("Requisição"), className: "max-w-[30rem] truncate", render: (r) => <Mono><span className="text-kumo-subtle">{r.method} </span>{r.host}{r.path}{r.query}</Mono>, text: (r) => `${r.host}${r.path}${r.query}` },
                { key: "rule", label: tr("Regra"), className: "max-w-64 truncate", render: (r) => r.rule_description || r.description || r.rule_id || "—" },
                { key: "edge_status", label: tr("Status"), num: true },
                { key: "mitre", label: tr("MITRE"), render: (r) => r.mitre ? <Badge variant="outline">{r.mitre}</Badge> : null },
              ]}
            />
          </Section>
        </>
      )}

      {data.relatedAsn.length > 0 && (
        <Section title={tr("Outros IPs do mesmo ASN{0} com eventos", [s.asn ? ` (AS${s.asn})` : ""])} flush>
          <DataTable
            rows={data.relatedAsn}
            onRow={(r) => onInvestigate(r.key)}
            cols={[
              { key: "key", label: tr("IP"), render: (r) => <IpLink ip={r.key} onInvestigate={onInvestigate} /> },
              { key: "country", label: tr("País") },
              { key: "n", label: tr("Eventos"), num: true, render: (r) => fmtN(r.n) },
            ]}
          />
        </Section>
      )}
      <Section title={tr("Linha do tempo cronológica deste IP")} description={tr("Eventos de {0} em {1}, em ordem de ocorrência. Filtre por ASN dentro da linha do tempo.", [ip, zoneName])}
        right={<Button size="xs" variant="secondary" onClick={() => setDrawer(!drawer)}>{drawer ? "Recolher" : "Expandir"}</Button>}>
        {drawer ? <Timeline zoneId={zoneId} hours={hours} dark={dark} fixedIp={ip} compact /> : <Text variant="secondary" size="sm">{tr("Expanda para ver a sequência dos eventos deste IP neste domínio.")}</Text>}
      </Section>
    </div>
  );
}
