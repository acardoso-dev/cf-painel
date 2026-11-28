import { Banner, Grid, Text } from "@cloudflare/kumo";
import { ChartPalette } from "@cloudflare/kumo";
import { InfoIcon, WarningIcon } from "@phosphor-icons/react";
import { api, fmtN, qs } from "./lib";
import { BarList, DataTable, ErrorBanner, Heat, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { MultiSeries } from "./charts";

interface Sec<T> { ok: boolean; data?: T; error?: string }
interface KN { key: string; n: number }
interface TrafficData {
  window: { requestedHours: number; effectiveHours: number; from: string; to: string; granularity: string };
  timeline: Sec<{ t: string; [k: string]: string | number }[]>;
  cache: Sec<KN[]>; tls: Sec<KN[]>; hosts: Sec<KN[]>; countries: Sec<KN[]>; http: Sec<KN[]>;
  err52x: Sec<({ host: string; total: number } & Record<string, number | string>)[]>;
  slowPaths: Sec<{ host: string; path: string; n: number; avg_ms: number }[]>;
}

function Unavailable({ s }: { s: Sec<unknown> }) {
  return (
    <div className="px-4 py-3">
      <Text variant="secondary" size="sm">Indisponível para esta zona/plano.</Text>
      <div className="mt-1 font-mono text-[11px] text-kumo-subtle">{s.error}</div>
    </div>
  );
}

const ERR_COLS = ["520", "521", "522", "523", "524", "525", "526", "530"];
const ERR_LABELS: Record<string, string> = {
  "520": "520 resposta inválida", "521": "521 origem recusou", "522": "522 timeout conexão", "523": "523 inalcançável",
  "524": "524 timeout resposta", "525": "525 handshake TLS", "526": "526 certificado inválido", "530": "530 outro",
};

export function Traffic({ zoneId, hours, dark }: { zoneId: string; hours: number; dark: boolean }) {
  const { data, error, loading } = useApi(() => api<TrafficData>(`/api/zones/${zoneId}/traffic${qs({ hours })}`), [zoneId, hours]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const tl = data.timeline.ok ? data.timeline.data! : [];
  const points = tl.map((r) => ({ ...r, t: Date.parse(String(r.t)) } as { t: number; [k: string]: number }));
  const keys = ["2xx", "3xx", "4xx", "5xx"].filter((k) => points.some((p) => p[k]));
  const totals = Object.fromEntries(keys.map((k) => [k, points.reduce((s, p) => s + (p[k] || 0), 0)]));
  const all = Object.values(totals).reduce((a, b) => a + b, 0);
  const colors: Record<string, string> = {
    "2xx": ChartPalette.semantic("Success", dark), "3xx": ChartPalette.categorical(0, dark),
    "4xx": ChartPalette.semantic("Warning", dark), "5xx": ChartPalette.semantic("Attention", dark),
  };
  const max52 = Math.max(1, ...(data.err52x.data || []).map((r) => r.total));
  const maxSlow = Math.max(1, ...(data.slowPaths.data || []).map((r) => r.avg_ms));

  return (
    <div className="flex flex-col gap-4">
      <Text variant="secondary" size="sm">
        Visão da camada de origem, consultada <b>ao vivo</b> na GraphQL Analytics (<Mono>httpRequestsAdaptiveGroups</Mono>) — inclui todo o tráfego,
        não só eventos de segurança. Erros 52x indicam origem indisponível ou sob carga; latência alta em paths específicos aponta alvos de exaustão.
      </Text>
      {data.window.effectiveHours < data.window.requestedHours && (
        <Banner variant="alert" icon={<WarningIcon weight="fill" />} title="Janela reduzida"
          description={`O plano desta zona permite consultar até ${data.window.effectiveHours} h neste dataset; mostrando esse intervalo em vez de ${data.window.requestedHours} h.`} />
      )}

      {data.timeline.ok ? (
        <>
          <Grid variant="4up" gap="sm">
            <Kpi label="Requisições" value={fmtN(all)} sub={`últimas ${data.window.effectiveHours} h`} />
            <Kpi label="2xx" value={fmtN(totals["2xx"])} sub={all ? `${(((totals["2xx"] || 0) / all) * 100).toFixed(1)}%` : "—"} />
            <Kpi label="4xx" value={fmtN(totals["4xx"])} sub={all ? `${(((totals["4xx"] || 0) / all) * 100).toFixed(1)}%` : "—"} />
            <Kpi label="5xx" value={fmtN(totals["5xx"])} sub={all ? `${(((totals["5xx"] || 0) / all) * 100).toFixed(1)}%` : "—"} />
          </Grid>
          <Section title={`Status HTTP na borda (${data.window.granularity === "hour" ? "por hora" : "a cada 15 min"})`}>
            <MultiSeries points={points} keys={keys} colors={colors} dark={dark} yName="Requisições" />
          </Section>
        </>
      ) : (
        <Banner variant="secondary" icon={<InfoIcon weight="fill" />} title="Série de status indisponível" description={data.timeline.error} />
      )}

      <Section title="Erros 52x por host" flush>
        {data.err52x.ok ? (
          <DataTable
            rows={data.err52x.data!}
            empty="Nenhum erro 52x no período."
            cols={[
              { key: "host", label: "Host" },
              { key: "total", label: "Eventos", num: true, render: (r) => <Heat n={r.total} max={max52} /> },
              ...ERR_COLS.map((c) => ({ key: c, label: ERR_LABELS[c], num: true, render: (r: any) => fmtN(r[c] || 0) })),
            ]}
          />
        ) : <Unavailable s={data.err52x} />}
      </Section>

      <Section title="Paths mais lentos na origem (média)" flush>
        {data.slowPaths.ok ? (
          <DataTable
            rows={data.slowPaths.data!}
            empty="Sem dados de latência da origem."
            cols={[
              { key: "host", label: "Host" },
              { key: "path", label: "Path", className: "max-w-[30rem] truncate", render: (r) => <Mono>{r.path}</Mono> },
              { key: "n", label: "Requisições", num: true, render: (r) => fmtN(r.n) },
              { key: "avg_ms", label: "Média (ms)", num: true, render: (r) => <Heat n={r.avg_ms} max={maxSlow} tone="warning" /> },
            ]}
          />
        ) : <Unavailable s={data.slowPaths} />}
      </Section>

      <Grid variant="3up" gap="sm">
        {data.cache.ok ? <BarList title="Status de cache" rows={data.cache.data!} /> : <Section title="Status de cache" flush><Unavailable s={data.cache} /></Section>}
        {data.tls.ok ? <BarList title="Versões de TLS dos clientes" rows={data.tls.data!} /> : <Section title="TLS" flush><Unavailable s={data.tls} /></Section>}
        {data.http.ok ? <BarList title="Protocolo HTTP" rows={data.http.data!} /> : <Section title="Protocolo HTTP" flush><Unavailable s={data.http} /></Section>}
        {data.hosts.ok ? <BarList title="Hosts com mais requisições" rows={data.hosts.data!} /> : <Section title="Hosts" flush><Unavailable s={data.hosts} /></Section>}
        {data.countries.ok ? <BarList title="Países (todo o tráfego)" rows={data.countries.data!} /> : <Section title="Países" flush><Unavailable s={data.countries} /></Section>}
      </Grid>
    </div>
  );
}
