import { useState } from "react";
import { Badge, Banner, Grid, Input, LayerCard, Text } from "@cloudflare/kumo";
import { CrosshairIcon, WarningIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, qs } from "./lib";
import { FlowSection } from "./Flows";
import { ActionBadge, DataTable, ErrorBanner, Heat, IpLink, Loading, Mono, Section, SeverityBadge, pct, useApi } from "./ui";

interface Tech { id: string; name: string; tactic: string; description: string; events: number; ips: number; mitigated: number; not_mitigated: number; origin_2xx: number | null }
interface Triage {
  ip: string; country: string; asn: string; asn_desc: string; events: number; mitigated: number; not_mitigated: number;
  payload: number; sensitive: number; scanner: number; login: number; exposed: number; hosts: number; host_list: string[];
  mitre: string[]; first: string; last: string; severity: string; reason: string;
}
interface HuntData {
  params: { hours: number; burst: number; windowMin: number; loginMin: number; allowlist: number };
  pendingClassification: number;
  techniques: Tech[];
  triage: Triage[];
  probes: { host: string; path: string; events: number; ips: number; mitigated: number; origin_2xx: number; matched: string; last: string }[];
  scanners: { tool: string; events: number; ips: number; mitigated: number; origin_2xx: number; examples: string[] }[];
  bruteForce: { ip: string; attempts: number; peak: number; windows: number; paths: number; mitigated: number; hosts: string[]; last: string }[];
  bursts: { ip: string; start: string; n: number; paths: number; mitigated: number; hosts: string[]; country: string }[];
  payloadSamples: { datetime: string; client_ip: string; country: string; host: string; method: string; path: string; query: string; user_agent: string; action: string; source: string; hunt_match: string; edge_status: number; origin_status: number | null; ray_name: string }[];
}

const SEVS = ["Crítica", "Alta", "Média", "Baixa"];

export function Hunting({ zoneId, hours, dark, onInvestigate }: { zoneId: string; hours: number; dark: boolean; onInvestigate: (ip: string) => void }) {
  const [burst, setBurst] = useState("100");
  const [win, setWin] = useState("5");
  const [sevFilter, setSevFilter] = useState<string | null>(null);
  const { data, error, loading } = useApi(
    () => api<HuntData>(`/api/zones/${zoneId}/hunting${qs({ hours, burst, window: win })}`),
    [zoneId, hours, burst, win],
  );
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const sevCount = Object.fromEntries(SEVS.map((s) => [s, data.triage.filter((t) => t.severity === s).length]));
  const triage = sevFilter ? data.triage.filter((t) => t.severity === sevFilter) : data.triage;

  return (
    <div className="flex flex-col gap-4">
      <Text variant="secondary" size="sm">
        Cada consulta é mapeada para MITRE ATT&CK. O foco são os <b>passes</b>: requisições suspeitas que não foram mitigadas
        ou que a origem respondeu com 2xx. As listas de caminhos, payloads e user-agents vêm do documento de hunting da tabela <Mono>Cloudflare_CL</Mono>.
        {data.params.allowlist > 0 && <> {data.params.allowlist} IP(s) da allowlist estão excluídos.</>}
      </Text>

      {data.pendingClassification > 0 && (
        <Banner variant="secondary" icon={<WarningIcon weight="fill" />} title="Classificação em andamento"
          description={`${fmtN(data.pendingClassification)} eventos antigos ainda serão classificados pelo motor de hunting no próximo ciclo de coleta.`} />
      )}

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-5">
        {data.techniques.map((t) => (
          <LayerCard key={t.id}>
            <LayerCard.Secondary className="flex items-center justify-between gap-2">
              <Mono>{t.id}</Mono>
              <Badge variant="outline">{t.tactic}</Badge>
            </LayerCard.Secondary>
            <LayerCard.Primary>
              <Text bold>{t.name}</Text>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-2xl font-semibold tabular-nums">{fmtN(t.events)}</span>
                <Text variant="secondary" size="sm">eventos · {fmtN(t.ips)} IPs</Text>
              </div>
              <div className="mt-1 flex flex-wrap gap-2 text-xs">
                <span className="text-kumo-subtle">mitigados {pct(t.mitigated, t.events)}</span>
                {t.not_mitigated > 0 && <Badge variant="red">{fmtN(t.not_mitigated)} passaram</Badge>}
                {!!t.origin_2xx && <Badge variant="red">{fmtN(t.origin_2xx)} origem 2xx</Badge>}
              </div>
              <div className="mt-2"><Text variant="secondary" size="xs">{t.description}</Text></div>
            </LayerCard.Primary>
          </LayerCard>
        ))}
      </div>

      <FlowSection zoneId={zoneId} hours={hours} dark={dark} kind="technique" />

      <Section
        title="Triagem de IPs (severidade e prioridade)"
        description="Crítica: payload não mitigado ou arquivo sensível respondido com 2xx · Alta: sondagem sensível não mitigada · Média: scanner identificado ou sondagem mitigada · Baixa: apenas eventos mitigados."
        right={
          <div className="flex flex-wrap gap-1">
            {SEVS.map((s) => (
              <button key={s} type="button" className="cursor-pointer" onClick={() => setSevFilter(sevFilter === s ? null : s)}>
                <Badge variant={sevFilter === s ? "primary" : "outline"}>{s}: {sevCount[s]}</Badge>
              </button>
            ))}
          </div>
        }
        flush
      >
        <DataTable
          search
          rows={triage}
          empty="Nenhum IP com sinal de ataque no período."
          onRow={(r) => onInvestigate(r.ip)}
          cols={[
            { key: "severity", label: "Severidade", render: (r) => <SeverityBadge s={r.severity} /> },
            { key: "ip", label: "IP", render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
            { key: "country", label: "País" },
            { key: "asn", label: "ASN", render: (r) => <span className="whitespace-nowrap">{r.asn ? `AS${r.asn}` : "—"}<span className="ml-1 text-xs text-kumo-subtle">{r.asn_desc}</span></span> },
            { key: "reason", label: "Motivo", className: "max-w-72 whitespace-normal", render: (r) => <Text size="sm">{r.reason}</Text> },
            { key: "events", label: "Eventos", num: true, render: (r) => fmtN(r.events) },
            { key: "not_mitigated", label: "Não mitigados", num: true, render: (r) => <Heat n={r.not_mitigated} max={r.events} /> },
            { key: "mitre", label: "MITRE", render: (r) => <div className="flex flex-wrap gap-1">{r.mitre.map((m) => <Badge key={m} variant="outline">{m}</Badge>)}</div>, text: (r) => r.mitre.join(" ") },
            { key: "hosts", label: "Hosts", className: "max-w-56 truncate", render: (r) => <span title={r.host_list.join(", ")}>{r.host_list.slice(0, 2).join(", ")}{r.hosts > 2 ? ` +${r.hosts - 2}` : ""}</span>, text: (r) => r.host_list.join(" ") },
            { key: "last", label: "Último", render: (r) => <span className="whitespace-nowrap">{fmtDt(r.last)}</span> },
          ]}
        />
      </Section>

      <Section title="T1190 | Payloads de exploração e path traversal" description="Ordenado com os não mitigados primeiro." flush>
        <DataTable
          rows={data.payloadSamples}
          empty="Nenhum payload de exploração no período."
          cols={[
            { key: "datetime", label: "Quando", render: (r) => <span className="whitespace-nowrap">{fmtDt(r.datetime)}</span> },
            { key: "client_ip", label: "IP", render: (r) => <IpLink ip={r.client_ip} onInvestigate={onInvestigate} /> },
            { key: "action", label: "Ação", render: (r) => <ActionBadge action={r.action} /> },
            { key: "uri", label: "Requisição", className: "max-w-[28rem] truncate", render: (r) => <Mono><span className="text-kumo-subtle">{r.method} </span>{r.host}{r.path}{r.query}</Mono>, text: (r) => `${r.host}${r.path}${r.query}` },
            { key: "hunt_match", label: "Casou", className: "max-w-56 truncate", render: (r) => <Mono className="text-kumo-subtle">{r.hunt_match}</Mono> },
            { key: "origin_status", label: "Origem", num: true, render: (r) => r.origin_status ? <Badge variant={r.origin_status < 300 ? "red" : "neutral"}>{r.origin_status}</Badge> : "—" },
          ]}
        />
      </Section>

      <Grid variant="2up" gap="sm">
        <Section title="T1595.003 | Sondagem de arquivos sensíveis" flush>
          <DataTable
            search
            rows={data.probes}
            empty="Nenhuma sondagem de arquivos sensíveis."
            cols={[
              { key: "path", label: "Path", className: "max-w-72 truncate", render: (r) => <span title={`${r.host}${r.path}`}><Mono>{r.path}</Mono><div className="text-xs text-kumo-subtle">{r.host}</div></span>, text: (r) => `${r.host}${r.path}` },
              { key: "events", label: "Eventos", num: true },
              { key: "ips", label: "IPs", num: true },
              { key: "mitigated", label: "% mitigado", num: true, render: (r) => pct(r.mitigated, r.events) },
              { key: "origin_2xx", label: "Origem 2xx", num: true, render: (r) => <Heat n={r.origin_2xx} max={1} /> },
            ]}
          />
        </Section>

        <Section title="T1595.002 | Ferramentas e clientes automatizados (user-agent)" flush>
          <DataTable
            rows={data.scanners}
            empty="Nenhuma ferramenta identificada."
            cols={[
              { key: "tool", label: "Ferramenta", render: (r) => <span title={r.examples.join("\n")}><Mono>{r.tool}</Mono></span> },
              { key: "events", label: "Eventos", num: true, render: (r) => fmtN(r.events) },
              { key: "ips", label: "IPs", num: true },
              { key: "mitigated", label: "% mitigado", num: true, render: (r) => pct(r.mitigated, r.events) },
              { key: "origin_2xx", label: "Origem 2xx", num: true, render: (r) => <Heat n={r.origin_2xx} max={r.events} /> },
            ]}
          />
        </Section>
      </Grid>

      <Grid variant="2up" gap="sm">
        <Section title="T1110 | Força bruta em caminhos de login"
          description={`IPs com ${data.params.loginMin}+ eventos de segurança em endpoints de autenticação no período.`} flush>
          <DataTable
            rows={data.bruteForce}
            empty="Nenhum padrão de força bruta."
            cols={[
              { key: "ip", label: "IP", render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
              { key: "attempts", label: "Tentativas", num: true, render: (r) => fmtN(r.attempts) },
              { key: "peak", label: `Pico/${data.params.windowMin} min`, num: true },
              { key: "mitigated", label: "% mitigado", num: true, render: (r) => pct(r.mitigated, r.attempts) },
              { key: "hosts", label: "Hosts", className: "max-w-56 truncate", render: (r) => r.hosts.join(", ") },
            ]}
          />
        </Section>

        <Section
          title="T1499 | Picos de volume por IP"
          right={
            <div className="flex items-center gap-2">
              <Text variant="secondary" size="xs">≥</Text>
              <Input size="xs" className="w-20" aria-label="Limite de eventos" value={burst} onChange={(e) => setBurst(e.target.value.replace(/\D/g, ""))} />
              <Text variant="secondary" size="xs">eventos em</Text>
              <Input size="xs" className="w-14" aria-label="Janela em minutos" value={win} onChange={(e) => setWin(e.target.value.replace(/\D/g, ""))} />
              <Text variant="secondary" size="xs">min</Text>
            </div>
          }
          flush
        >
          <DataTable
            rows={data.bursts}
            empty="Nenhum pico acima do limite."
            cols={[
              { key: "ip", label: "IP", render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
              { key: "start", label: "Janela", render: (r) => <span className="whitespace-nowrap">{fmtDt(r.start)}</span> },
              { key: "n", label: "Eventos", num: true, render: (r) => fmtN(r.n) },
              { key: "paths", label: "Paths", num: true },
              { key: "mitigated", label: "% mitigado", num: true, render: (r) => pct(r.mitigated, r.n) },
              { key: "country", label: "País" },
            ]}
          />
        </Section>
      </Grid>

      <div className="flex items-center gap-2 text-kumo-subtle">
        <CrosshairIcon />
        <Text variant="secondary" size="xs">
          Os dados vêm dos eventos de segurança (firewallEventsAdaptive). Requisições que não acionaram nenhum produto de segurança não aparecem aqui — para isso é necessário o Logpush (http_requests).
        </Text>
      </div>
    </div>
  );
}
