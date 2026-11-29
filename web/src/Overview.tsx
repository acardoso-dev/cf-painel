import { Grid, LayerCard } from "@cloudflare/kumo";
import { actionClass, api, fmtN, labelHours, qs, type ActionClass, type Filters, type Summary } from "./lib";
import { ActionBadge, BarList, ErrorBanner, Kpi, Loading, useApi } from "./ui";
import { ActionTimeline } from "./charts";
import { FlowSection } from "./Flows";
import { tr } from "./i18n";

export function Overview({
  zoneId, hours, dark, onFilter, onInvestigate,
}: { zoneId: string; hours: number; dark: boolean; onFilter: (f: Filters) => void; onInvestigate: (ip: string) => void }) {
  const { data: s, error, loading } = useApi(
    () => api<Summary>(`/api/zones/${zoneId}/summary${qs({ hours })}`),
    [zoneId, hours],
  );

  if (loading && !s) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!s) return null;

  const total = s.total?.n || 0;
  const sumBy = (cls: ActionClass) => s.byAction.filter((a) => actionClass(a.key) === cls).reduce((x, a) => x + a.n, 0);
  const blocked = sumBy("block");
  const challenged = sumBy("challenge");
  const pct = (n: number) => (total ? tr("{0}% dos eventos", [((n / total) * 100).toFixed(1)]) : "—");

  return (
    <div className="flex flex-col gap-4">
      <Grid variant="4up" gap="sm">
        <Kpi label={tr("Eventos de segurança")} value={fmtN(total)} sub={tr("últimas {0}", [labelHours(hours)])} />
        <Kpi label={tr("IPs únicos")} value={fmtN(s.total?.ips)} sub={tr("origens distintas")} />
        <Kpi label={tr("Bloqueados")} value={fmtN(blocked)} sub={pct(blocked)} />
        <Kpi label={tr("Desafiados")} value={fmtN(challenged)} sub={pct(challenged)} />
      </Grid>

      <LayerCard>
        <LayerCard.Secondary>{tr("Eventos por")} {s.bucket === "hour" ? "hora" : "dia"}</LayerCard.Secondary>
        <LayerCard.Primary>
          <ActionTimeline timeline={s.timeline} bucket={s.bucket} hours={hours} dark={dark} height={280} />
        </LayerCard.Primary>
      </LayerCard>

      <FlowSection zoneId={zoneId} hours={hours} dark={dark} kind="origin" />

      <Grid variant="3up" gap="sm">
        <BarList title={tr("Por ação")} rows={s.byAction} onPick={(v) => onFilter({ action: v })} label={(r) => <ActionBadge action={r.key} />} />
        <BarList title={tr("Por serviço (source)")} rows={s.bySource} onPick={(v) => onFilter({ source: v })} />
        <BarList
          title={tr("Top IPs (clique para investigar)")} rows={s.ips} onPick={(v) => onInvestigate(v)}
          label={(r) => <span className="font-mono text-[13px]">{r.key}</span>}
          sub={(r) => [r.country, r.asn ? tr("AS{0}", [r.asn]) : null].filter(Boolean).join(" · ")}
        />
        <BarList
          title={tr("Top regras disparadas")} rows={s.rules} onPick={(v) => onFilter({ rule: v })}
          label={(r) => r.label || r.key} sub={(r) => r.source || ""}
        />
        <BarList title={tr("Top países")} rows={s.countries} onPick={(v) => onFilter({ country: v })} />
        <BarList title={tr("Top ASNs")} rows={s.asns} onPick={(v) => onFilter({ asn: v })} label={(r) => tr("AS{0}", [r.key])} sub={(r) => r.label || ""} />
        <BarList title={tr("Top paths")} rows={s.paths} onPick={(v) => onFilter({ path: v })} label={(r) => <span className="font-mono text-[13px]">{r.key}</span>} />
        <BarList title={tr("Top hosts")} rows={s.hosts} onPick={(v) => onFilter({ host: v })} />
      </Grid>
    </div>
  );
}
