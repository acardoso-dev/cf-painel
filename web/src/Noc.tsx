// Login e NOC: abuso em endpoints de autenticação, picos de tráfego e erros 5xx.

import { useState } from "react";
import { Badge, Button, Text } from "@cloudflare/kumo";
import { api, fmtDt, fmtN } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useAnalyst, useApi } from "./ui";
import { WafRuleDialog } from "./write";
import { tr } from "./i18n";

type Variant = React.ComponentProps<typeof Badge>["variant"];
const VERDICT: Record<string, [string, Variant]> = {
  credential_stuffing: ["Credential stuffing", "red"], brute_force: [tr("Força bruta"), "red"], volumetrico: [tr("Volume alto"), "orange"], normal: ["Normal", "green"],
};
interface Snap { series: { t: string; total: number; e5xx: number }[]; last: { t: string; total: number; e5xx: number; rate5xx: number } | null; median: number; spike: boolean; highErrors: boolean }
interface Path { path: string; requests: number; ips: number; fail: number; failShare: number; topIp: { ip: string; n: number } | null; verdict: string }
interface Abuse { window: { hours: number }; truncated: boolean; paths: Path[]; topIps: { ip: string; n: number }[] }

export function Noc({ zoneId, zoneName }: { zoneId: string; zoneName?: string }) {
  const analyst = useAnalyst();
  const [hours, setHours] = useState(6);
  const [rule, setRule] = useState<string | null>(null);
  const snap = useApi(() => api<Snap>(`/api/zones/${zoneId}/noc`), [zoneId]);
  const abuse = useApi(() => api<Abuse>(`/api/zones/${zoneId}/auth-abuse?hours=${hours}`), [zoneId, hours]);
  const max = Math.max(1, ...(snap.data?.series ?? []).map((s) => s.total));
  return (
    <div className="flex flex-col gap-4">
      {snap.loading && !snap.data ? <Loading /> : snap.error ? <ErrorBanner message={snap.error} /> : snap.data && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Kpi label={tr("Última hora cheia")} value={fmtN(snap.data.last?.total ?? 0)} sub={snap.data.last ? fmtDt(snap.data.last.t) : undefined} />
            <Kpi label={tr("Mediana por hora")} value={fmtN(snap.data.median)} sub={snap.data.spike ? tr("Pico acima de 4x") : tr("Dentro do normal")} />
            <Kpi label={tr("5xx na última hora")} value={fmtN(snap.data.last?.e5xx ?? 0)} sub={snap.data.last ? tr("{0}% das requisições", [Math.round(snap.data.last.rate5xx * 100)]) : undefined} />
            <Kpi label={tr("Estado")} value={snap.data.spike || snap.data.highErrors ? tr("Atenção") : "Normal"} />
          </div>
          <Section title={tr("Requisições por hora (26h)")} description={tr("Barra em laranja = tem 5xx.")}>
            <div className="flex h-28 items-end gap-0.5">
              {snap.data.series.map((s) => (
                <div key={s.t} title={`${fmtDt(s.t)}: ${s.total} (5xx: ${s.e5xx})`} className={`flex-1 rounded-t ${s.e5xx > 0 ? "bg-kumo-warning" : "bg-kumo-brand"}`} style={{ height: `${Math.max(2, (s.total / max) * 100)}%` }} />
              ))}
            </div>
          </Section>
        </>
      )}
      <Section title={tr("Abuso em endpoints de login")} flush
        description={tr("POST em caminhos como login, auth, token, xmlrpc. Credential stuffing: muitos IPs, poucas tentativas por IP, maioria falhando.")}
        right={<div className="flex gap-1">{[3, 6, 24].map((h) => <Button key={h} size="xs" variant={hours === h ? "primary" : "secondary"} onClick={() => setHours(h)}>{h}h</Button>)}</div>}>
        {abuse.loading && !abuse.data ? <Loading /> : abuse.error ? <div className="p-3"><ErrorBanner message={abuse.error} /></div> : (
          <DataTable<Path> rows={abuse.data?.paths ?? []} empty={tr("Nenhum POST em caminhos de autenticação no período.")} cols={[
            { key: "verdict", label: tr("Veredito"), render: (r) => <Badge variant={VERDICT[r.verdict]?.[1]}>{VERDICT[r.verdict]?.[0] ?? r.verdict}</Badge> },
            { key: "path", label: tr("Caminho"), render: (r) => <Mono>{r.path}</Mono> },
            { key: "requests", label: tr("Requisições"), num: true, render: (r) => fmtN(r.requests) },
            { key: "ips", label: tr("IPs"), num: true, render: (r) => fmtN(r.ips) },
            { key: "failShare", label: tr("Falhas"), num: true, render: (r) => `${Math.round(r.failShare * 100)}%` },
            { key: "topIp", label: tr("IP mais ativo"), render: (r) => r.topIp ? <Mono>{r.topIp.ip} ({r.topIp.n})</Mono> : "—" },
            { key: "act", label: "", render: (r) => analyst && r.verdict !== "normal" ? <Button size="xs" onClick={() => setRule(r.path)}>{tr("Criar regra")}</Button> : null },
          ]} />
        )}
        {abuse.data?.truncated && <div className="px-4 pb-3"><Text variant="secondary" size="xs">{tr("Resultado truncado em 2000 grupos: reduza a janela.")}</Text></div>}
      </Section>
      <WafRuleDialog open={rule !== null} onOpenChange={(o) => !o && setRule(null)} zoneId={zoneId} zoneName={zoneName}
        initial={{ field: "path", text: rule ?? "", action: "managed_challenge", description: tr("Proteção de login {0}", [rule ?? ""]) }} />
    </div>
  );
}
