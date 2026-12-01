// Consumo e volumetria: quem consome banda, quem envia corpo grande e picos por hora. Só leitura.

import { useState } from "react";
import { Badge, Banner, Select, Text } from "@cloudflare/kumo";
import { api, fmtDt, fmtN } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { tr } from "./i18n";

interface Row { requests: number; respBytes: number; reqBytes: number; respShare: number; avgResp: number; avgReq: number; flags: string[] }
interface Data {
  window: { hours: number }; sampled: boolean;
  totals: { requests: number; respBytes: number; reqBytes: number };
  paths: (Row & { host: string; path: string })[];
  ips: (Row & { ip: string; asn: string; country: string })[];
  uploads: (Row & { host: string; path: string; method: string; ip: string })[];
  series: { t: string; requests: number; bytes: number }[];
  spikes: { t: string; bytes: number; ratio: number }[];
}

export const fmtBytes = (n: number) => {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0, v = n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toLocaleString(undefined, { maximumFractionDigits: v >= 100 ? 0 : 1 })} ${u[i]}`;
};

const FLAG: Record<string, [string, "orange" | "red"]> = {
  concentrado: [tr("Concentra a banda"), "orange"], envio_grande: [tr("Envio grande"), "red"], resposta_grande: [tr("Resposta grande"), "orange"],
};
const Flags = ({ f }: { f: string[] }) => <span className="flex flex-wrap gap-1">{f.length ? f.map((x) => <Badge key={x} variant={FLAG[x][1]}>{FLAG[x][0]}</Badge>) : <span className="text-kumo-subtle">—</span>}</span>;
const Share = ({ v }: { v: number }) => (
  <div className="flex items-center gap-2"><div className="h-1.5 w-16 overflow-hidden rounded bg-kumo-line"><div className="h-full" style={{ width: `${Math.min(100, v * 100)}%`, background: "#f6821f" }} /></div><span className="tabular-nums text-xs">{(v * 100).toFixed(0)}%</span></div>
);

export function Volume({ zoneId }: { zoneId: string }) {
  const [hours, setHours] = useState("24");
  const { data, error, loading } = useApi(() => api<Data>(`/api/zones/${zoneId}/volume?hours=${hours}`), [zoneId, hours]);
  const max = Math.max(1, ...(data?.series ?? []).map((s) => s.bytes));
  const spike = new Set((data?.spikes ?? []).map((s) => s.t));
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <Text variant="secondary" size="sm">{tr("Banda e volume por recurso, IP e hora. Leitura direta da Cloudflare; nada é gravado no painel.")}</Text>
        </div>
        <Select label={tr("Período")} value={hours} items={{ "6": tr("6 horas"), "24": tr("24 horas"), "72": tr("3 dias"), "168": tr("7 dias") }} onValueChange={(v) => setHours(String(v))} />
      </div>
      {loading && !data && <Loading />}
      {error && <ErrorBanner message={error} />}
      {data && !data.totals && <ErrorBanner message={(data as unknown as { error?: string }).error || tr("Resposta inesperada da Cloudflare.")} />}
      {data && data.totals && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Kpi label={tr("Requisições")} value={fmtN(data.totals.requests)} />
            <Kpi label={tr("Banda enviada aos visitantes")} value={fmtBytes(data.totals.respBytes)} sub={data.totals.requests ? tr("{0} por requisição", [fmtBytes(data.totals.respBytes / data.totals.requests)]) : undefined} />
            <Kpi label={tr("Dados recebidos dos visitantes")} value={fmtBytes(data.totals.reqBytes)} />
            <Kpi label={tr("Picos de banda")} value={fmtN(data.spikes.length)} sub={data.spikes.length ? tr("hora(s) acima de 3x a mediana") : tr("nenhum")} />
          </div>
          <Section title={tr("Banda por hora")} description={tr("Barra em laranja = acima de 3x a mediana do período.")}>
            <div className="flex h-28 items-end gap-0.5 p-4">
              {data.series.map((s) => (
                <div key={s.t} title={`${fmtDt(s.t)}: ${fmtBytes(s.bytes)} · ${fmtN(s.requests)} req`} className={`flex-1 rounded-t ${spike.has(s.t) ? "bg-kumo-warning" : "bg-kumo-brand"}`} style={{ height: `${Math.max(2, (s.bytes / max) * 100)}%` }} />
              ))}
            </div>
          </Section>
          <Section title={tr("Recursos que mais consomem banda")} description={tr("Páginas e arquivos que mais saíram pela Cloudflare.")}>
            <DataTable rows={data.paths} search cols={[
              { key: "host", label: tr("Host") },
              { key: "path", label: tr("Caminho"), render: (r) => <Mono>{r.path}</Mono> },
              { key: "requests", label: tr("Req."), num: true, render: (r) => fmtN(r.requests), filter: false },
              { key: "respBytes", label: tr("Banda"), num: true, render: (r) => fmtBytes(r.respBytes), text: (r) => String(r.respBytes), filter: false },
              { key: "respShare", label: tr("% da banda"), render: (r) => <Share v={r.respShare} />, text: (r) => String(r.respShare), filter: false },
              { key: "avgResp", label: tr("Média/req."), num: true, render: (r) => fmtBytes(r.avgResp), filter: false },
              { key: "flags", label: tr("Sinal"), render: (r) => <Flags f={r.flags} />, text: (r) => r.flags.join(" "), filter: false },
            ]} />
          </Section>
          <Section title={tr("Visitantes que mais consomem banda")} description={tr("Raspagem e download em massa costumam aparecer aqui, mesmo sem disparar regra do WAF.")}>
            <DataTable rows={data.ips} search cols={[
              { key: "ip", label: "IP", render: (r) => <Mono>{r.ip}</Mono> },
              { key: "country", label: tr("País") },
              { key: "asn", label: "ASN", render: (r) => <Mono>{r.asn}</Mono> },
              { key: "requests", label: tr("Req."), num: true, render: (r) => fmtN(r.requests), filter: false },
              { key: "respBytes", label: tr("Banda"), num: true, render: (r) => fmtBytes(r.respBytes), text: (r) => String(r.respBytes), filter: false },
              { key: "respShare", label: tr("% da banda"), render: (r) => <Share v={r.respShare} />, text: (r) => String(r.respShare), filter: false },
              { key: "flags", label: tr("Sinal"), render: (r) => <Flags f={r.flags} />, text: (r) => r.flags.join(" "), filter: false },
            ]} />
          </Section>
          <Section title={tr("Maiores envios (POST, PUT, PATCH)")} description={tr("Corpo grande enviado ao site: upload abusivo ou carga de ataque volumosa. Mostra o tamanho, não o conteúdo.")}>
            <DataTable rows={data.uploads} search cols={[
              { key: "method", label: tr("Método") },
              { key: "host", label: tr("Host") },
              { key: "path", label: tr("Caminho"), render: (r) => <Mono>{r.path}</Mono> },
              { key: "ip", label: "IP", render: (r) => <Mono>{r.ip}</Mono> },
              { key: "requests", label: tr("Req."), num: true, render: (r) => fmtN(r.requests), filter: false },
              { key: "reqBytes", label: tr("Enviado"), num: true, render: (r) => fmtBytes(r.reqBytes), text: (r) => String(r.reqBytes), filter: false },
              { key: "avgReq", label: tr("Média/req."), num: true, render: (r) => fmtBytes(r.avgReq), filter: false },
              { key: "flags", label: tr("Sinal"), render: (r) => <Flags f={r.flags} />, text: (r) => r.flags.join(" "), filter: false },
            ]} />
          </Section>
          <Banner variant="default" title={tr("Como ler")} description={tr("Valores estimados por amostragem da Cloudflare. Os sinais usam limites fixos (25% da banda, 256 KB enviados por requisição, 5 MB de resposta por requisição) e servem para olhar primeiro onde há desvio.")} />
        </>
      )}
    </div>
  );
}
