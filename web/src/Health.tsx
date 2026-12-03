import { useMemo } from "react";
import { Badge, Banner, Grid, LayerCard, Meter, Text } from "@cloudflare/kumo";
import { CheckCircleIcon, InfoIcon, WarningCircleIcon, WarningIcon } from "@phosphor-icons/react";
import { ago, api, fmtDt, fmtN } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { MultiSeries } from "./charts";
import { tr, tx } from "./i18n";

export interface BudgetInfo {
  limits: { readsPerDay: number; writesPerDay: number; maxDbBytes: number; share: number; subrequests: number; maxEventsPerRun: number; maxLagHours: number; minKeepHours: number };
  usage: { day: string; rows_read: number; rows_written: number; d1_queries: number; api_calls: number; events_in: number; events_skipped: number; events_deleted: number; notes: string | null };
  readsCap: number; writesCap: number; readPct: number; writePct: number; size: number | null; sizePct: number | null;
  ingest: "full" | "economy" | "paused"; canWriteConfig: boolean; canReport: boolean;
}

interface HealthData {
  config: { retentionDays: number; backfillHours: number; allowedZones: string[] };
  budget: BudgetInfo;
  zones: {
    id: string; name: string; plan: string | null; events_last_run: string | null; events_last_ts: string | null; events_error: string | null;
    config_last_run: string | null; config_error: string | null; oldest: string | null; newest: string | null; last14d: number;
  }[];
  daily: { day: string; zone: string; n: number }[];
  usage: { day: string; rows_read: number; rows_written: number; events_in: number; events_skipped: number; events_deleted: number; db_size: number | null; notes: string | null }[];
  pendingClassification: number;
  totals: { events: number; oldest: string | null; dns: number; rules: number; rulesets: number };
}

const stale = (s: string | null, min: number) => !s || Date.now() - Date.parse(s) > min * 60_000;
const mb = (b: number | null | undefined) => (b ? `${(b / 1048576).toFixed(1)} MB` : "—");
const isGap = (e: string | null) => !!e && e.startsWith("Lacuna");

export const INGEST_LABEL: Record<BudgetInfo["ingest"], string> = {
  full: "Normal", economy: tr("Econômico (só mitigados/suspeitos)"), paused: tr("Pausado até 00:00 UTC"),
};

function meterTone(p: number) {
  return p >= 0.85 ? "bg-kumo-danger!" : p >= 0.5 ? "bg-kumo-warning!" : undefined;
}

export function Health({ dark }: { dark: boolean }) {
  const { data, error, loading } = useApi(() => api<HealthData>("/api/health"), []);
  const { data: ai } = useApi(() => api<{ provider: string; limits: { neurons: number | null; usd: number | null }; used: { neurons: number | null; usd: number | null; calls: number; blocked: number } }>("/api/soc/ai.usage").catch(() => null), []);

  const charts = useMemo(() => {
    if (!data) return null;
    const days: string[] = [];
    for (let i = 13; i >= 0; i--) days.push(new Date(Date.now() - i * 86400_000).toISOString().slice(0, 10));
    const zones = [...new Set(data.daily.map((d) => d.zone))];
    const ev = days.map((d) => {
      const o: Record<string, number> = { t: Date.parse(`${d}T00:00:00Z`) };
      for (const r of data.daily.filter((x) => x.day === d)) o[r.zone] = (o[r.zone] || 0) + r.n;
      return o as { t: number; [k: string]: number };
    });
    const us = days.map((d) => {
      const u = data.usage.find((x) => x.day === d);
      return { t: Date.parse(`${d}T00:00:00Z`), "Linhas lidas": u?.rows_read || 0, "Linhas escritas": u?.rows_written || 0 };
    });
    return { ev, zones, us };
  }, [data]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data || !charts) return null;

  const b = data.budget;
  const L = b.limits;
  const problems = data.zones.filter((z) => (z.events_error && !isGap(z.events_error)) || z.config_error || stale(z.events_last_run, 40) || stale(z.config_last_run, 180));

  return (
    <div className="flex flex-col gap-4">
      {problems.length === 0 ? (
        <Banner icon={<CheckCircleIcon weight="fill" />} title={tr("Coleta saudável")} description={tr("Todas as zonas foram coletadas recentemente e sem erros.")} />
      ) : (
        <Banner variant="error" icon={<WarningCircleIcon weight="fill" />} title={tr("{0} zona(s) com problema ou atraso na coleta", [problems.length])}
          description={problems.map((z) => z.name).join(", ")} />
      )}

      <Section
        title={tr("Cotas do plano gratuito (hoje, UTC)")}
        description={tr("Os limites do D1 são da conta inteira; o painel se limita a {0}% deles (USAGE_SHARE) para sobrar espaço aos seus outros projetos. Ao passar do limite no plano gratuito as consultas falham até 00:00 UTC — não há cobrança.", [Math.round(L.share * 100)])}
      >
        <div className="grid grid-cols-1 gap-5 md:grid-cols-3">
          <div>
            <Meter label={tr("Linhas lidas (D1)")} value={Math.min(100, b.readPct * 100)} indicatorClassName={meterTone(b.readPct)}
              customValue={`${fmtN(b.usage.rows_read)} / ${fmtN(b.readsCap)}`} />
            <Text variant="secondary" size="xs">{tr("Limite da conta:")} {fmtN(L.readsPerDay)}{tr("/dia · relatórios suspensos em 90%")}</Text>
          </div>
          <div>
            <Meter label={tr("Linhas escritas (D1)")} value={Math.min(100, b.writePct * 100)} indicatorClassName={meterTone(b.writePct)}
              customValue={`${fmtN(b.usage.rows_written)} / ${fmtN(b.writesCap)}`} />
            <Text variant="secondary" size="xs">{tr("Limite da conta:")} {fmtN(L.writesPerDay)}{tr("/dia · econômico em 50%, pausa em 85%")}</Text>
          </div>
          <div>
            <Meter label={tr("Tamanho do banco")} value={Math.min(100, (b.sizePct || 0) * 100)} indicatorClassName={meterTone(b.sizePct || 0)}
              customValue={`${mb(b.size)} / ${mb(L.maxDbBytes)}`} />
            <Text variant="secondary" size="xs">{tr("Limpeza automática dos mais antigos a partir de 75%, até voltar a 65%")}</Text>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <Badge variant={b.ingest === "full" ? "success" : b.ingest === "economy" ? "warning" : "error"} appearance="dot">
            {tr("Coleta:")} {INGEST_LABEL[b.ingest]}
          </Badge>
          <Badge variant="neutral">{fmtN(b.usage.events_in)} {tr("eventos gravados hoje")}</Badge>
          {b.usage.events_skipped > 0 && <Badge variant="warning">{fmtN(b.usage.events_skipped)} {tr("descartados (modo econômico)")}</Badge>}
          {b.usage.events_deleted > 0 && <Badge variant="neutral">{fmtN(b.usage.events_deleted)} {tr("removidos pela limpeza")}</Badge>}
          {ai && ai.provider === "workers-ai" && (
            <Badge variant={ai.limits.neurons && (ai.used.neurons ?? 0) / ai.limits.neurons > 0.85 ? "warning" : "neutral"}>
              {tr("Workers AI hoje:")} {fmtN(Math.round(ai.used.neurons ?? 0))} neurons · {fmtN(ai.used.calls)} {tr("chamadas")}{ai.used.blocked > 0 ? ` · ${ai.used.blocked} ${tr("bloqueadas")}` : ""}
            </Badge>
          )}
          {ai && ai.provider !== "workers-ai" && (
            <Badge variant={ai.limits.usd && (ai.used.usd ?? 0) / ai.limits.usd > 0.85 ? "warning" : "neutral"}>
              {tr("IA ({0}) hoje:", [ai.provider])} US$ {(ai.used.usd ?? 0).toFixed(4)} · {fmtN(ai.used.calls)} {tr("chamadas")}{ai.used.blocked > 0 ? ` · ${ai.used.blocked} ${tr("bloqueadas")}` : ""}
            </Badge>
          )}
          <Badge variant="outline">{fmtN(b.usage.d1_queries)} {tr("consultas ·")} {fmtN(b.usage.api_calls)} {tr("chamadas à API")}</Badge>
        </div>
        {b.usage.notes && <div className="mt-3"><Text variant="secondary" size="sm">{tr("Última nota:")} {tx(b.usage.notes)}</Text></div>}
      </Section>

      <Grid variant="2up" gap="sm">
        <Section title={tr("Consumo do D1 por dia (14 dias)")}>
          <MultiSeries points={charts.us} keys={["Linhas lidas", "Linhas escritas"]} dark={dark} type="bar" height={220} />
        </Section>
        <Section title={tr("Eventos gravados por dia (14 dias)")}>
          <MultiSeries points={charts.ev} keys={charts.zones} dark={dark} type="bar" height={220} yName={tr("Eventos")} />
        </Section>
      </Grid>

      <Grid variant="4up" gap="sm">
        <Kpi label={tr("Eventos no D1 (aprox.)")} value={fmtN(data.totals.events)} sub={tr("mais antigo: {0}", [fmtDt(data.totals.oldest)])} />
        <Kpi label={tr("Domínios")} value={fmtN(data.zones.length)} sub={data.config.allowedZones.length ? tr("restritos por ALLOWED_ZONES") : tr("todos que o token enxerga")} />
        <Kpi label={tr("Registros DNS / regras")} value={`${fmtN(data.totals.dns)} / ${fmtN(data.totals.rules)}`} sub={`${fmtN(data.totals.rulesets)} rulesets`} />
        <Kpi label={tr("Aguardando classificação")} value={fmtN(data.pendingClassification)} sub={tr("motor de hunting")} />
      </Grid>

      <Section title={tr("Estado por domínio")} flush>
        <DataTable
          rows={data.zones}
          cols={[
            { key: "name", label: tr("Domínio"), render: (z) => <span className="flex items-center gap-2">{z.name}{z.plan ? <Badge variant="neutral">{z.plan}</Badge> : null}</span> },
            { key: "status", label: tr("Situação"), render: (z) => (z.events_error && !isGap(z.events_error)) || z.config_error
              ? <Badge variant="error" appearance="dot">{tr("erro")}</Badge>
              : isGap(z.events_error) ? <Badge variant="warning" appearance="dot">{tr("lacuna")}</Badge>
              : stale(z.events_last_run, 40) ? <Badge variant="warning" appearance="dot">{tr("atrasada")}</Badge>
              : <Badge variant="success" appearance="dot">{tr("ok")}</Badge> },
            { key: "events_last_run", label: tr("Coleta de eventos"), render: (z) => ago(z.events_last_run) },
            { key: "lag", label: tr("Atraso da coleta"), render: (z) => { const m = z.events_last_ts ? Math.round((Date.now() - Date.parse(z.events_last_ts)) / 60000) : null; return m === null ? <Badge variant="neutral">—</Badge> : <Badge variant={m > 180 ? "error" : m > 60 ? "warning" : "success"}>{m < 60 ? `${m} min` : `${Math.round(m / 60)} h`}</Badge>; } },
            { key: "events_last_ts", label: tr("Eventos até"), render: (z) => <span className="whitespace-nowrap">{fmtDt(z.events_last_ts)}</span> },
            { key: "config_last_run", label: tr("Configuração"), render: (z) => ago(z.config_last_run) },
            { key: "last14d", label: tr("Gravados em 14 dias"), num: true, render: (z) => fmtN(z.last14d) },
            { key: "oldest", label: tr("Mais antigo guardado"), render: (z) => <span className="whitespace-nowrap">{fmtDt(z.oldest)}</span> },
            { key: "err", label: tr("Observação"), className: "max-w-96 whitespace-normal", render: (z) => (z.events_error || z.config_error)
              ? <Text variant={isGap(z.events_error) && !z.config_error ? "secondary" : "error"} size="xs">{[z.events_error, z.config_error].filter(Boolean).join(" | ")}</Text> : "—" },
          ]}
        />
      </Section>

      <LayerCard>
        <LayerCard.Secondary className="flex items-center gap-2"><InfoIcon /> {tr("Proteções e configuração do coletor")}</LayerCard.Secondary>
        <LayerCard.Primary>
          <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-[260px_minmax(0,1fr)]">
            <dt className="text-kumo-subtle">{tr("Retenção por idade")}</dt><dd>{data.config.retentionDays} {tr("dias (RETENTION_DAYS) + limpeza por tamanho")}</dd>
            <dt className="text-kumo-subtle">{tr("Nunca apaga eventos mais novos que")}</dt><dd>{L.minKeepHours} {tr("h (MIN_KEEP_HOURS)")}</dd>
            <dt className="text-kumo-subtle">{tr("Por execução do cron")}</dt><dd>{tr("até")} {fmtN(L.maxEventsPerRun)} {tr("eventos e")} {L.subrequests} {tr("subrequests (limite do plano: 50)")}</dd>
            <dt className="text-kumo-subtle">{tr("Atraso máximo antes de pular")}</dt><dd>{L.maxLagHours} {tr("h (MAX_LAG_HOURS) — a lacuna fica registrada")}</dd>
            <dt className="text-kumo-subtle">{tr("Cron Triggers usados")}</dt><dd>{tr("1 de 5 da conta (a cada 10 min; configuração e limpeza no início de cada hora)")}</dd>
            <dt className="text-kumo-subtle">{tr("Cache das consultas")}</dt><dd>{tr("relatórios por 5 min, listas por 1 min (não relê o D1 a cada clique)")}</dd>
          </dl>
        </LayerCard.Primary>
      </LayerCard>
    </div>
  );
}
