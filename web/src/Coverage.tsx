// Cobertura e pontos cegos: cruza os registros DNS da zona com os eventos de segurança do período.
// Mostra quais hosts o WAF nunca viu (fora do proxy, ou sem tráfego) — um mapa novo, independente
// do grafo de ataque (AttackGraph.tsx), que é orientado a evento.

import { useState } from "react";
import { Badge, Text } from "@cloudflare/kumo";
import { api, fmtDt, fmtN, qs } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { tr } from "./i18n";

type CoverageStatus = "fora_do_proxy" | "sem_eventos" | "coberto" | "nao_declarado";

interface CoverageHost {
  host: string; status: CoverageStatus; proxied: boolean | null; type: string | null;
  events: number; suspicious: number; mitigated: number; last_seen: string | null;
}
interface CoverageData {
  zone_id: string; hours: number;
  totals: { declared: number; proxied: number; notProxied: number; covered: number; blind: number; undeclared: number };
  hosts: CoverageHost[];
}

const STATUS_PT: Record<CoverageStatus, string> = {
  fora_do_proxy: tr("Fora do proxy"), sem_eventos: tr("Sem eventos"), coberto: tr("Coberto"), nao_declarado: tr("Sem registro DNS"),
};
const STATUS_VARIANT: Record<CoverageStatus, React.ComponentProps<typeof Badge>["variant"]> = {
  fora_do_proxy: "red", sem_eventos: "orange", coberto: "success", nao_declarado: "neutral",
};
const STATUS_DOT: Record<CoverageStatus, string> = {
  fora_do_proxy: "bg-red-500", sem_eventos: "bg-amber-500", coberto: "bg-emerald-500", nao_declarado: "bg-kumo-subtle",
};

/** Bolha de host: tamanho pelo volume de eventos, cor pelo status — sem física, só um layout compacto em grade. */
function Bubble({ h, onClick }: { h: CoverageHost; onClick: () => void }) {
  const size = h.events > 0 ? Math.min(72, 28 + Math.round(Math.sqrt(h.events) * 6)) : 28;
  return (
    <button
      type="button"
      onClick={onClick}
      title={`${h.host} · ${STATUS_PT[h.status]} · ${tr("{0} eventos", [fmtN(h.events)])}`}
      className="group flex flex-col items-center gap-1 rounded-lg p-2 hover:bg-kumo-surface-hover"
    >
      <span
        className={`flex items-center justify-center rounded-full text-[10px] font-medium text-white ${STATUS_DOT[h.status]} ${h.suspicious > 0 ? "ring-2 ring-red-400 ring-offset-1" : ""}`}
        style={{ width: size, height: size }}
      >
        {h.events > 0 ? fmtN(h.events) : ""}
      </span>
      <span className="max-w-20 truncate text-[11px] text-kumo-subtle group-hover:text-kumo-primary">{h.host}</span>
    </button>
  );
}

export function Coverage({ zoneId, hours, dark }: { zoneId: string; hours: number; dark: boolean }) {
  const [selected, setSelected] = useState<CoverageHost | null>(null);
  const { data, error, loading } = useApi(() => api<CoverageData>(`/api/zones/${zoneId}/coverage${qs({ hours })}`), [zoneId, hours]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const groups: { status: CoverageStatus; label: string; hint: string }[] = [
    { status: "fora_do_proxy", label: tr("Fora do proxy — o WAF não vê"), hint: tr("Registro DNS existe mas não está atrás da Cloudflare. Nenhuma regra do painel se aplica aqui.") },
    { status: "sem_eventos", label: tr("Sem eventos no período"), hint: tr("Está atrás do proxy, mas nada apareceu no WAF — sem tráfego, ou vale conferir se o host está mesmo ativo.") },
    { status: "coberto", label: tr("Coberto"), hint: tr("Apareceu no WAF no período: o painel está vendo tráfego real neste host.") },
    { status: "nao_declarado", label: tr("Sem registro DNS"), hint: tr("Apareceu em eventos mas não há registro DNS correspondente nesta zona (ex.: registro removido).") },
  ];

  return (
    <div className="flex flex-col gap-4">
      <Text variant="secondary" size="sm">
        {tr("Cruza os registros DNS da zona com os eventos do período para achar pontos cegos: hosts que existem mas o WAF nunca viu passar nada, ou que nem estão atrás do proxy.")}
      </Text>

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Kpi label={tr("Hosts declarados no DNS")} value={fmtN(data.totals.declared)} />
        <Kpi label={tr("Pontos cegos")} value={fmtN(data.totals.blind)} sub={tr("fora do proxy + sem eventos")} />
        <Kpi label={tr("Cobertos no período")} value={fmtN(data.totals.covered)} />
        <Kpi label={tr("Sem registro DNS")} value={fmtN(data.totals.undeclared)} sub={tr("apareceu em evento, não no DNS")} />
      </div>

      {groups.map((g) => {
        const hosts = data.hosts.filter((h) => h.status === g.status);
        if (!hosts.length) return null;
        return (
          <Section key={g.status} title={<span className="flex items-center gap-2">{g.label} <Badge variant={STATUS_VARIANT[g.status]}>{hosts.length}</Badge></span>} description={g.hint} flush>
            <div className="flex flex-wrap gap-1 p-3">
              {hosts.map((h) => <Bubble key={h.host} h={h} onClick={() => setSelected(h)} />)}
            </div>
          </Section>
        );
      })}

      {selected && (
        <Section title={selected.host} description={tr("Detalhe do host selecionado.")} flush>
          <div className="flex flex-col gap-2 p-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={STATUS_VARIANT[selected.status]} appearance="dot">{STATUS_PT[selected.status]}</Badge>
              {selected.type && <Badge variant="outline">{selected.type}</Badge>}
              {selected.proxied !== null && <Badge variant="outline">{selected.proxied ? tr("Proxy ligado") : tr("Proxy desligado (DNS only)")}</Badge>}
            </div>
            <Text size="sm"><Mono>{fmtN(selected.events)}</Mono> {tr("eventos")} · <Mono>{fmtN(selected.suspicious)}</Mono> {tr("com sinal de ataque")} · <Mono>{fmtN(selected.mitigated)}</Mono> {tr("mitigados")}</Text>
            <Text size="sm" variant="secondary">{tr("Último evento")}: {fmtDt(selected.last_seen)}</Text>
          </div>
        </Section>
      )}

      <Section title={tr("Tabela completa")} flush>
        <DataTable<CoverageHost> search rows={data.hosts} empty={tr("Nenhum host encontrado.")} cols={[
          { key: "host", label: tr("Host") },
          { key: "status", label: tr("Status"), render: (r) => <Badge variant={STATUS_VARIANT[r.status]} appearance="dot">{STATUS_PT[r.status]}</Badge> },
          { key: "type", label: tr("Tipo DNS"), render: (r) => r.type ?? "—" },
          { key: "proxied", label: tr("Proxy"), render: (r) => r.proxied === null ? "—" : r.proxied ? tr("sim") : tr("não") },
          { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
          { key: "suspicious", label: tr("Sinal de ataque"), num: true, render: (r) => fmtN(r.suspicious) },
          { key: "mitigated", label: tr("Mitigados"), num: true, render: (r) => fmtN(r.mitigated) },
          { key: "last_seen", label: tr("Último evento"), render: (r) => fmtDt(r.last_seen) },
        ]} />
      </Section>
    </div>
  );
}
