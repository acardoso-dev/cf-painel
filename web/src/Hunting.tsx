import { useState } from "react";
import { Badge, Banner, Grid, Input, LayerCard, Text } from "@cloudflare/kumo";
import { CrosshairIcon, WarningIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, qs } from "./lib";
import { FlowSection } from "./Flows";
import { ActionBadge, DataTable, ErrorBanner, Heat, IpLink, Loading, Mono, Section, SeverityBadge, pct, useApi } from "./ui";
import { tr } from "./i18n";

interface Tech {
  id: string; name: string; tactic: string; description: string; detect: string; feature: string;
  events: number; ips: number; mitigated: number; not_mitigated: number; origin_2xx: number | null;
}
interface ScoreRow { datetime: string; client_ip: string; country: string; host: string; method: string; path: string; query: string; action: string; source: string; attack_score: number | null; sqli_score: number | null; xss_score: number | null; rce_score: number | null; bot_score: number | null; origin_status: number | null }
interface Triage {
  ip: string; country: string; asn: string; asn_desc: string; events: number; mitigated: number; not_mitigated: number;
  payload: number; sensitive: number; scanner: number; login: number; exposed: number; hosts: number; host_list: string[];
  mitre: string[]; first: string; last: string; severity: string; reason: string;
}
interface HuntData {
  params: { hours: number; burst: number; windowMin: number; loginMin: number };
  pendingClassification: number;
  tactics: string[];
  techniques: Tech[];
  signalFields: { accepted: string[]; refused: string[]; extended: boolean; checked: string | null } | null;
  signalCoverage: { total: number; attack: number; bot: number; ja4: number; ipClass: number; leaked: number };
  attackScore: ScoreRow[];
  bots: { ip: string; country: string; events: number; min_score: number; uas: number; ja4s: number; mitigated: number; hosts: number; last: string }[];
  ja4: { ja4: string; ips: number; events: number; uas: number; mitigated: number; min_score: number | null; threat: number; ua: string; last: string }[];
  leaked: { host: string; ip: string; events: number; result: string; mitigated: number; last: string }[];
  sources: { source: string; label: string; events: number; ips: number; mitigated: number; origin_2xx: number }[];
  triage: Triage[];
  probes: { host: string; path: string; events: number; ips: number; mitigated: number; origin_2xx: number; matched: string; last: string }[];
  scanners: { tool: string; events: number; ips: number; mitigated: number; origin_2xx: number; examples: string[] }[];
  bruteForce: { ip: string; attempts: number; peak: number; windows: number; paths: number; mitigated: number; hosts: string[]; last: string }[];
  bursts: { ip: string; start: string; n: number; paths: number; mitigated: number; hosts: string[]; country: string }[];
  payloadSamples: { datetime: string; client_ip: string; country: string; host: string; method: string; path: string; query: string; user_agent: string; action: string; source: string; hunt_match: string; edge_status: number; origin_status: number | null; ray_name: string }[];
}

const SEVS = ["Crítica", "Alta", "Média", "Baixa"];

const TACTIC_PT: Record<string, string> = {
  Reconnaissance: tr("Reconhecimento"), "Initial Access": tr("Acesso inicial"), Execution: tr("Execução"), Persistence: tr("Persistência"),
  "Defense Evasion": tr("Evasão de defesa"), "Credential Access": tr("Acesso a credenciais"), Collection: tr("Coleta"), Impact: tr("Impacto"),
};

/** Link da técnica no site do MITRE (subtécnica: T1110.003 → T1110/003). */
const mitreUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

/** Cor do WAF Attack Score: 1–20 ataque, 21–50 provável ataque, acima disso tráfego limpo. */
function ScoreBadge({ n }: { n: number | null }) {
  if (n == null) return <span className="text-kumo-subtle">—</span>;
  return <Badge variant={n <= 20 ? "red" : n <= 50 ? "orange" : "neutral"}>{n}</Badge>;
}

/**
 * Confiança do user-agent reportado, a partir da diversidade de UAs sob a MESMA impressão JA4 (TLS).
 * O user-agent é um cabeçalho que o próprio cliente declara — trivial de falsificar (curl -A, sqlmap
 * --user-agent, bibliotecas como fake-useragent). O JA4 vem do handshake TLS da biblioteca/stack real
 * por trás da requisição e é bem mais caro de imitar. Se a mesma impressão JA4 aparece se dizendo
 * Chrome, Firefox e Safari em eventos diferentes, não é o mesmo navegador — é uma ferramenta/script
 * trocando de identidade a cada requisição.
 */
function UaTrust({ uas }: { uas: number }) {
  if (uas <= 1) return <Badge variant="success">{tr("Consistente")}</Badge>;
  if (uas === 2) return <Badge variant="orange">{tr("Atenção")}</Badge>;
  return <Badge variant="red">{tr("Provável spoof")}</Badge>;
}

function SignalCoverage({ c, f }: { c: HuntData["signalCoverage"]; f: HuntData["signalFields"] }) {
  const items: [string, number][] = [
    ["WAF Attack Score", c.attack], ["Bot Score", c.bot], ["JA4", c.ja4], [tr("Classe do IP"), c.ipClass], ["Credenciais vazadas", c.leaked],
  ];
  return (
    <div className="flex flex-wrap items-center gap-2 text-xs">
      <Text variant="secondary" size="xs">{tr("Sinais do WAF presentes nos eventos coletados (")}{fmtN(c.total)}):</Text>
      {items.map(([k, n]) => (
        <Badge key={k} variant={n > 0 ? "success" : "outline"}>{k}: {c.total ? pct(n, c.total) : "—"}</Badge>
      ))}
      <Text variant="secondary" size="xs">{tr("Sinal ausente = campo indisponível no plano da zona ou evento coletado antes desta versão.")}</Text>
      {f ? (
        <Text variant="secondary" size="xs">
          {tr("API da Cloudflare (")}{fmtDt(f.checked || "")}): {f.refused.length === 0 && f.extended ? tr("aceitou todos os campos de sinal.") : <>{tr("recusou")} <Mono>{f.refused.join(", ") || tr("o conjunto estendido")}</Mono>{tr("; aceitou")} <Mono>{f.accepted.join(", ") || "nenhum"}</Mono>.</>}
        </Text>
      ) : <Text variant="secondary" size="xs">{tr("A API ainda não foi consultada com os campos de sinal; aguarde a próxima coleta.")}</Text>}
    </div>
  );
}

function MitreMatrix({ techniques, tactics }: { techniques: Tech[]; tactics: string[] }) {
  const [onlyHits, setOnlyHits] = useState(false);
  const cols = tactics
    .map((tactic) => ({
      tactic,
      list: techniques.filter((t) => t.tactic === tactic && (!onlyHits || t.events > 0)).sort((a, b) => a.id.localeCompare(b.id)),
      all: techniques.filter((t) => t.tactic === tactic),
    }))
    .filter((c) => c.all.length > 0);
  const hit = techniques.filter((t) => t.events > 0).length;
  return (
    <Section
      title={tr("Matriz MITRE ATT&CK")}
      description={tr("{0} de {1} técnicas com eventos no período. Só entram técnicas que um WAF consegue observar em requisições HTTP.", [hit, techniques.length])}
      right={
        <button type="button" className="cursor-pointer" onClick={() => setOnlyHits(!onlyHits)}>
          <Badge variant={onlyHits ? "primary" : "outline"}>{tr("Só com eventos")}</Badge>
        </button>
      }
    >
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
        {cols.map((c) => (
          <div key={c.tactic} className="flex flex-col gap-2">
            <div className="flex items-center justify-between border-b border-kumo-hairline pb-1">
              <Text bold size="sm">{TACTIC_PT[c.tactic] ?? c.tactic}</Text>
              <Text variant="secondary" size="xs">{c.tactic}</Text>
            </div>
            {c.list.length === 0 && <Text variant="secondary" size="xs">{tr("Nenhuma técnica com eventos.")}</Text>}
            {c.list.map((t) => (
              <div key={t.id} className={`rounded-md border border-kumo-hairline p-2 ${t.id.includes(".") ? "ml-3" : ""} ${t.events > 0 ? "" : "opacity-60"}`}>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <a href={mitreUrl(t.id)} target="_blank" rel="noreferrer" className="hover:underline"><Mono>{t.id}</Mono></a>
                    <div className="text-sm font-medium leading-tight">{t.name}</div>
                  </div>
                  <span className="text-xl font-semibold tabular-nums">{fmtN(t.events)}</span>
                </div>
                {t.events > 0 && (
                  <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
                    <span className="text-kumo-subtle">{fmtN(t.ips)} {tr("IPs · mitigados")} {pct(t.mitigated, t.events)}</span>
                    {t.not_mitigated > 0 && <Badge variant="red">{fmtN(t.not_mitigated)} {tr("passaram")}</Badge>}
                    {!!t.origin_2xx && <Badge variant="red">{fmtN(t.origin_2xx)} {tr("origem 2xx")}</Badge>}
                  </div>
                )}
                <div className="mt-1"><Text variant="secondary" size="xs">{t.description}</Text></div>
                <details className="mt-1 text-xs text-kumo-subtle">
                  <summary className="cursor-pointer">{tr("Como detecta")}</summary>
                  <div className="mt-1">{t.detect}</div>
                  <div className="mt-1"><b>{tr("Recurso:")}</b> {t.feature}</div>
                </details>
              </div>
            ))}
          </div>
        ))}
      </div>
    </Section>
  );
}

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
        {tr("Cada detecção é mapeada para MITRE ATT&CK. O foco são os")} <b>{tr("passes")}</b>{tr(": requisições suspeitas que não foram mitigadas ou que a origem respondeu com 2xx. Além do conteúdo da requisição, o painel usa os sinais calculados pelo WAF da Cloudflare: Attack Score, Bot Score, credenciais vazadas, classe do IP e o produto que gerou o evento.")}
      </Text>

      {data.pendingClassification > 0 && (
        <Banner variant="secondary" icon={<WarningIcon weight="fill" />} title={tr("Classificação em andamento")}
          description={tr("{0} eventos antigos ainda serão classificados pelo motor de hunting no próximo ciclo de coleta.", [fmtN(data.pendingClassification)])} />
      )}

      <MitreMatrix techniques={data.techniques} tactics={data.tactics} />

      <SignalCoverage c={data.signalCoverage} f={data.signalFields} />

      <FlowSection zoneId={zoneId} hours={hours} dark={dark} kind="technique" />

      <Section
        title={tr("Triagem de IPs (severidade e prioridade)")}
        description={tr("Crítica: ataque, payload, comando ou web shell não mitigado, ou arquivo sensível respondido com 2xx · Alta: credencial vazada, sondagem sensível ou origem Tor não mitigadas · Média: scanner, bot ou sinal já mitigado · Baixa: apenas eventos mitigados.")}
        right={
          <div className="flex flex-wrap gap-1">
            {SEVS.map((s) => (
              <button key={s} type="button" className="cursor-pointer" onClick={() => setSevFilter(sevFilter === s ? null : s)}>
                <Badge variant={sevFilter === s ? "primary" : "outline"}>{tr(s)}: {sevCount[s]}</Badge>
              </button>
            ))}
          </div>
        }
        flush
      >
        <DataTable
          search
          rows={triage}
          empty={tr("Nenhum IP com sinal de ataque no período.")}
          onRow={(r) => onInvestigate(r.ip)}
          cols={[
            { key: "severity", label: tr("Severidade"), render: (r) => <SeverityBadge s={r.severity} /> },
            { key: "ip", label: tr("IP"), render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
            { key: "country", label: tr("País") },
            { key: "asn", label: tr("ASN"), render: (r) => <span className="whitespace-nowrap">{r.asn ? tr("AS{0}", [r.asn]) : "—"}<span className="ml-1 text-xs text-kumo-subtle">{r.asn_desc}</span></span> },
            { key: "reason", label: tr("Motivo"), className: "max-w-72 whitespace-normal", render: (r) => <Text size="sm">{r.reason}</Text> },
            { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
            { key: "not_mitigated", label: tr("Não mitigados"), num: true, render: (r) => <Heat n={r.not_mitigated} max={r.events} /> },
            { key: "mitre", label: tr("MITRE"), render: (r) => <div className="flex flex-wrap gap-1">{r.mitre.map((m) => <Badge key={m} variant="outline">{m}</Badge>)}</div>, text: (r) => r.mitre.join(" ") },
            { key: "hosts", label: tr("Hosts"), className: "max-w-56 truncate", render: (r) => <span title={r.host_list.join(", ")}>{r.host_list.slice(0, 2).join(", ")}{r.hosts > 2 ? ` +${r.hosts - 2}` : ""}</span>, text: (r) => r.host_list.join(" ") },
            { key: "last", label: tr("Último"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.last)}</span> },
          ]}
        />
      </Section>

      <Section title={tr("T1190 · T1059 · T1105 · T1027 | Payloads, comandos e evasão")} description={tr("Payloads de exploração, injeção de comando, XSS, downloads e ofuscação na URI. Ordenado com os não mitigados primeiro.")} flush>
        <DataTable
          rows={data.payloadSamples}
          empty={tr("Nenhum payload de exploração no período.")}
          cols={[
            { key: "datetime", label: tr("Quando"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.datetime)}</span> },
            { key: "client_ip", label: tr("IP"), render: (r) => <IpLink ip={r.client_ip} onInvestigate={onInvestigate} /> },
            { key: "action", label: tr("Ação"), render: (r) => <ActionBadge action={r.action} /> },
            { key: "uri", label: tr("Requisição"), className: "max-w-[28rem] truncate", render: (r) => <Mono><span className="text-kumo-subtle">{r.method} </span>{r.host}{r.path}{r.query}</Mono>, text: (r) => `${r.host}${r.path}${r.query}` },
            { key: "hunt_match", label: tr("Casou"), className: "max-w-56 truncate", render: (r) => <Mono className="text-kumo-subtle">{r.hunt_match}</Mono> },
            { key: "origin_status", label: tr("Origem"), num: true, render: (r) => r.origin_status ? <Badge variant={r.origin_status < 300 ? "red" : "neutral"}>{r.origin_status}</Badge> : "—" },
          ]}
        />
      </Section>

      <Grid variant="2up" gap="sm">
        <Section title={tr("T1595.003 · T1552 · T1505.003 · T1133 · T1592.002 | Sondagem de arquivos e serviços")} flush>
          <DataTable
            search
            rows={data.probes}
            empty={tr("Nenhuma sondagem de arquivos sensíveis.")}
            cols={[
              { key: "path", label: tr("Path"), className: "max-w-72 truncate", render: (r) => <span title={`${r.host}${r.path}`}><Mono>{r.path}</Mono><div className="text-xs text-kumo-subtle">{r.host}</div></span>, text: (r) => `${r.host}${r.path}` },
              { key: "events", label: tr("Eventos"), num: true },
              { key: "ips", label: tr("IPs"), num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.events) },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={1} /> },
            ]}
          />
        </Section>

        <Section title={tr("T1595.002 | Ferramentas e clientes automatizados (user-agent)")} flush>
          <DataTable
            rows={data.scanners}
            empty={tr("Nenhuma ferramenta identificada.")}
            cols={[
              { key: "tool", label: tr("Ferramenta"), render: (r) => <span title={r.examples.join("\n")}><Mono>{r.tool}</Mono></span> },
              { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
              { key: "ips", label: tr("IPs"), num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.events) },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={r.events} /> },
            ]}
          />
        </Section>
      </Grid>

      <Grid variant="2up" gap="sm">
        <Section title={tr("T1110 | Força bruta (T1110.001 palpite, T1110.003 spraying)")}
          description={tr("IPs com {0}+ eventos de segurança em endpoints de autenticação no período.", [data.params.loginMin])} flush>
          <DataTable
            rows={data.bruteForce}
            empty={tr("Nenhum padrão de força bruta.")}
            cols={[
              { key: "ip", label: tr("IP"), render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
              { key: "attempts", label: tr("Tentativas"), num: true, render: (r) => fmtN(r.attempts) },
              { key: "peak", label: `Pico/${data.params.windowMin} min`, num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.attempts) },
              { key: "hosts", label: tr("Hosts"), className: "max-w-56 truncate", render: (r) => r.hosts.join(", ") },
            ]}
          />
        </Section>

        <Section
          title={tr("T1499 | Picos de volume por IP")}
          right={
            <div className="flex items-center gap-2">
              <Text variant="secondary" size="xs">≥</Text>
              <Input size="xs" className="w-20" aria-label={tr("Limite de eventos")} value={burst} onChange={(e) => setBurst(e.target.value.replace(/\D/g, ""))} />
              <Text variant="secondary" size="xs">{tr("eventos em")}</Text>
              <Input size="xs" className="w-14" aria-label={tr("Janela em minutos")} value={win} onChange={(e) => setWin(e.target.value.replace(/\D/g, ""))} />
              <Text variant="secondary" size="xs">{tr("min")}</Text>
            </div>
          }
          flush
        >
          <DataTable
            rows={data.bursts}
            empty={tr("Nenhum pico acima do limite.")}
            cols={[
              { key: "ip", label: tr("IP"), render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
              { key: "start", label: tr("Janela"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.start)}</span> },
              { key: "n", label: tr("Eventos"), num: true, render: (r) => fmtN(r.n) },
              { key: "paths", label: tr("Paths"), num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.n) },
              { key: "country", label: tr("País") },
            ]}
          />
        </Section>
      </Grid>

      <Section
        title={tr("WAF Attack Score: ataques apontados pelo WAF")}
        description={tr("Score de 1 a 20 = ataque, 21 a 50 = provável ataque. O WAF analisa também o corpo da requisição, então pega o que a URI não mostra. Passes primeiro: bom ponto de partida para criar regras.")}
        flush
      >
        <DataTable
          search
          rows={data.attackScore}
          empty={tr("Nenhum evento com Attack Score baixo. O sinal depende do plano da zona; veja a cobertura acima.")}
          onRow={(r) => onInvestigate(r.client_ip)}
          cols={[
            { key: "datetime", label: tr("Quando"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.datetime)}</span> },
            { key: "client_ip", label: tr("IP"), render: (r) => <IpLink ip={r.client_ip} onInvestigate={onInvestigate} /> },
            { key: "action", label: tr("Ação"), render: (r) => <ActionBadge action={r.action} /> },
            { key: "uri", label: tr("Requisição"), className: "max-w-[24rem] truncate", render: (r) => <Mono><span className="text-kumo-subtle">{r.method} </span>{r.host}{r.path}{r.query}</Mono>, text: (r) => `${r.host}${r.path}${r.query}` },
            { key: "attack_score", label: tr("Geral"), render: (r) => <ScoreBadge n={r.attack_score} /> },
            { key: "sqli_score", label: tr("SQLi"), render: (r) => <ScoreBadge n={r.sqli_score} /> },
            { key: "xss_score", label: tr("XSS"), render: (r) => <ScoreBadge n={r.xss_score} /> },
            { key: "rce_score", label: tr("RCE"), render: (r) => <ScoreBadge n={r.rce_score} /> },
            { key: "origin_status", label: tr("Origem"), num: true, render: (r) => r.origin_status ? <Badge variant={r.origin_status < 300 ? "red" : "neutral"}>{r.origin_status}</Badge> : "—" },
          ]}
        />
      </Section>

      <Grid variant="2up" gap="sm">
        <Section title={tr("Bot Score baixo | tráfego automatizado")} description={tr("Score de 1 a 29 indica automação. Vários user-agents ou JA4 diferentes no mesmo IP sugerem troca de identidade.")} flush>
          <DataTable
            rows={data.bots}
            empty={tr("Nenhum evento com Bot Score baixo. Exige Bot Management na zona.")}
            cols={[
              { key: "ip", label: tr("IP"), render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
              { key: "country", label: tr("País") },
              { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
              { key: "min_score", label: tr("Menor score"), render: (r) => <ScoreBadge n={r.min_score} /> },
              { key: "uas", label: tr("User-agents"), num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.events) },
            ]}
          />
        </Section>

        <Section title={tr("Impressões JA4 (TLS) · confiança do user-agent")} description={tr("A mesma impressão TLS vinda de vários IPs indica a mesma ferramenta ou botnet. Se essa impressão também aparece com vários user-agents diferentes, o cabeçalho está sendo trocado a cada requisição — o UA sozinho não identifica o cliente, só o que ele diz ser.")} flush>
          <DataTable
            rows={data.ja4}
            empty={tr("Nenhuma impressão JA4 relevante. O sinal depende do plano da zona.")}
            cols={[
              { key: "ja4", label: tr("JA4"), className: "max-w-56 truncate", render: (r) => <span title={r.ja4}><Mono>{r.ja4}</Mono></span> },
              { key: "ips", label: tr("IPs"), num: true },
              { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
              { key: "uas", label: tr("User-agents"), num: true },
              { key: "trust", label: tr("Confiança do UA"), render: (r) => <UaTrust uas={r.uas} /> },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.events) },
              { key: "min_score", label: tr("Bot score"), render: (r) => <ScoreBadge n={r.min_score} /> },
            ]}
          />
        </Section>
      </Grid>

      <Grid variant="2up" gap="sm">
        <Section title={tr("T1078 · T1110.004 | Credenciais vazadas")} description={tr("Logins cuja credencial consta em vazamentos conhecidos (Leaked Credentials Detection).")} flush>
          <DataTable
            rows={data.leaked}
            empty={tr("Nenhum login com credencial vazada. Requer a detecção ativa e uma regra que a use.")}
            cols={[
              { key: "host", label: tr("Host"), className: "max-w-56 truncate" },
              { key: "ip", label: tr("IP"), render: (r) => <IpLink ip={r.ip} onInvestigate={onInvestigate} /> },
              { key: "events", label: tr("Eventos"), num: true },
              { key: "result", label: tr("Resultado"), className: "max-w-56 truncate", render: (r) => <Mono>{r.result}</Mono> },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.events) },
            ]}
          />
        </Section>

        <Section title={tr("Cobertura por recurso do WAF")} description={tr("Qual produto gerou cada evento e quanto ele realmente mitigou.")} flush>
          <DataTable
            rows={data.sources}
            empty={tr("Sem eventos no período.")}
            cols={[
              { key: "label", label: tr("Recurso"), render: (r) => <span title={r.source}>{r.label}</span> },
              { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
              { key: "ips", label: tr("IPs"), num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.events) },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={r.events} /> },
            ]}
          />
        </Section>
      </Grid>

      <div className="flex items-center gap-2 text-kumo-subtle">
        <CrosshairIcon />
        <Text variant="secondary" size="xs">
          {tr("Os dados vêm dos eventos de segurança (firewallEventsAdaptive). Requisições que não acionaram nenhum produto de segurança não aparecem aqui — para isso é necessário o Logpush (http_requests).")}
        </Text>
      </div>
    </div>
  );
}
