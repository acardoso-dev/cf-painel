// Resumo executivo: situação, quatro números, evolução e pontos de atenção em linguagem direta.
// É o mesmo cálculo da primeira página do relatório em PDF.

import { useState } from "react";
import { Badge, Banner, Button, Select, Text } from "@cloudflare/kumo";
import { FilePdfIcon } from "@phosphor-icons/react";
import { api, fmtN, qs } from "./lib";
import { ErrorBanner, Loading, Section, useApi } from "./ui";
import { tr } from "./i18n";

interface Delta { cur: number; prev: number; pct: number | null }
interface Summary {
  status: "ok" | "attention" | "critical"; headline: string; subline: string; attempts: Delta; compare?: { key: string; delta: Delta }[];
  efficacy: { pct: number | null; prevPct: number | null }; incidents: { total: number; open: number; resolved: number };
  response: { mttaMin: number | null; slaMin: number; breached: number };
  attention: { level: "alert" | "warn" | "ok"; title: string; detail: string }[];
  domains: { zone: string; status: "ok" | "attention" | "critical"; efficacy: number | null }[];
  countries: { name: string; share: number }[];
}
interface Data { meta: { periodLabel: string; prevLabel: string; generatedAt: string }; summary: Summary; daily: { day: string; mitigated: number; monitored: number; escaped: number; other: number }[] }

const TONE = {
  ok: { bg: "rgba(34,197,94,.10)", bd: "rgba(34,197,94,.45)", dot: "#16a34a", mark: "✓" },
  attention: { bg: "rgba(246,130,31,.10)", bd: "rgba(246,130,31,.5)", dot: "#f6821f", mark: "!" },
  critical: { bg: "rgba(239,68,68,.10)", bd: "rgba(239,68,68,.5)", dot: "#dc2626", mark: "!" },
};
const LEVEL: Record<string, { bg: string; fg: string; mark: string }> = {
  alert: { bg: "rgba(239,68,68,.18)", fg: "#f87171", mark: "!" },
  warn: { bg: "rgba(246,130,31,.18)", fg: "#fb923c", mark: "!" },
  ok: { bg: "rgba(34,197,94,.18)", fg: "#4ade80", mark: "✓" },
};

const CMP_LABEL: Record<string, string> = { events: "Tentativas de ataque", mitigated: "Barradas", monitored: "Só monitoradas", escaped: "Chegaram sem bloqueio", reached: "Suspeitas que chegaram ao site", ips: "IPs distintos" };
// Para "chegaram sem bloqueio" e "suspeitas", subir é ruim; para "barradas", subir é neutro (mais ataques).
const BAD_UP = new Set(["escaped", "reached", "events", "ips"]);

const pctTxt = (v: number | null) => (v === null ? "—" : `${v.toLocaleString(undefined, { maximumFractionDigits: 1 })}%`);

function Card({ label, value, sub, subTone }: { label: string; value: string; sub: string; subTone?: "good" | "bad" | "mute" }) {
  const col = subTone === "good" ? "#4ade80" : subTone === "bad" ? "#f87171" : undefined;
  return (
    <div className="rounded-xl border border-kumo-line p-4">
      <Text variant="secondary" size="xs">{label}</Text>
      <div className="mt-1 text-3xl font-semibold tabular-nums text-kumo-strong">{value}</div>
      <div className="text-xs text-kumo-subtle" style={col ? { color: col } : undefined}>{sub}</div>
    </div>
  );
}

function Bars({ daily }: { daily: Data["daily"] }) {
  const tot = (x: Data["daily"][number]) => x.mitigated + x.monitored + x.escaped + x.other;
  const max = Math.max(...daily.map(tot), 1);
  return (
    <div>
      <div className="flex h-40 items-end gap-2">
        {daily.map((x) => (
          <div key={x.day} className="flex h-full flex-1 items-end" title={`${x.day}: ${fmtN(tot(x))}`}>
            <div className="flex w-full flex-col-reverse overflow-hidden rounded" style={{ height: `${(tot(x) / max) * 100}%`, minHeight: 2 }}>
              <div style={{ flex: x.mitigated, background: "#16a34a" }} /><div style={{ flex: x.monitored, background: "#3b82f6" }} />
              <div style={{ flex: x.escaped, background: "#dc2626" }} /><div style={{ flex: x.other, background: "#9ca3af" }} />
            </div>
          </div>
        ))}
      </div>
      <div className="mt-1 flex gap-2">{daily.map((x) => <div key={x.day} className="flex-1 text-center text-[11px] text-kumo-subtle">{x.day.slice(8, 10)}/{x.day.slice(5, 7)}</div>)}</div>
    </div>
  );
}

export function Executive() {
  const [kind, setKind] = useState<"weekly" | "monthly">("weekly");
  const { data, error, loading } = useApi(() => api<Data>(`/api/executive${qs({ kind })}`), [kind]);
  const s = data?.summary;
  const t = s ? TONE[s.status] : TONE.ok;
  const slaOk = s && s.response.mttaMin !== null ? s.response.mttaMin <= s.response.slaMin : null;
  const dl = s?.attempts.pct;
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <Text variant="heading" size="lg" as="h1">{tr("Resumo executivo de segurança")}</Text>
          <Text variant="secondary" size="sm">{data ? tr("{0} · comparado com o período anterior", [data.meta.periodLabel]) : tr("Visão simples para a diretoria")}</Text>
        </div>
        <div className="flex items-end gap-2">
          <Select label={tr("Período")} value={kind} items={{ weekly: tr("Últimos 7 dias"), monthly: tr("Últimos 30 dias") }} onValueChange={(v) => setKind(v === "monthly" ? "monthly" : "weekly")} />
          <Button variant="primary" icon={<FilePdfIcon />} onClick={() => { window.location.href = `/api/reports/pdf${qs({ kind, zone: "all", mode: "rolling" })}`; }}>{tr("Gerar PDF para a diretoria")}</Button>
        </div>
      </div>
      {loading && !data && <Loading />}
      {error && <ErrorBanner message={error} />}
      {s && data && (
        <>
          <div className="flex items-center gap-4 rounded-2xl border p-5" style={{ background: t.bg, borderColor: t.bd }}>
            <div className="flex h-12 w-12 flex-none items-center justify-center rounded-full text-2xl font-bold text-white" style={{ background: t.dot }}>{t.mark}</div>
            <div><div className="text-lg font-semibold text-kumo-strong">{s.headline}</div><div className="text-sm text-kumo-subtle">{s.subline}</div></div>
          </div>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Card label={tr("Tentativas de ataque")} value={fmtN(s.attempts.cur)}
              sub={dl === null || dl === undefined ? tr("novo no período") : dl === 0 ? tr("estável") : tr("{0}% {1} que o período anterior", [Math.abs(dl).toFixed(0), dl > 0 ? tr("a mais") : tr("a menos")])}
              subTone={dl && dl > 0 ? "bad" : dl && dl < 0 ? "good" : "mute"} />
            <Card label={tr("Barradas automaticamente")} value={pctTxt(s.efficacy.pct)} sub={s.efficacy.prevPct === null ? tr("sem base de comparação") : tr("período anterior: {0}", [pctTxt(s.efficacy.prevPct)])} />
            <Card label={tr("Incidentes para a equipe")} value={fmtN(s.incidents.total)} sub={tr("{0} em aberto · {1} resolvidos", [s.incidents.open, s.incidents.resolved])} />
            <Card label={tr("Tempo até a primeira resposta")} value={s.response.mttaMin === null ? "—" : tr("{0} min", [s.response.mttaMin])}
              sub={slaOk === null ? tr("meta: {0} min", [s.response.slaMin]) : slaOk ? tr("meta {0} min: dentro", [s.response.slaMin]) : tr("meta {0} min: fora", [s.response.slaMin])} subTone={slaOk === false ? "bad" : slaOk ? "good" : "mute"} />
          </div>
          {s.compare && (
            <Section title={tr("Comparativo com o período anterior")} description={tr("{0} contra {1}", [data.meta.periodLabel, data.meta.prevLabel])}>
              <div className="overflow-x-auto p-4">
                <table className="w-full text-sm">
                  <thead><tr className="text-left text-xs text-kumo-subtle"><th className="py-1 font-medium">{tr("Indicador")}</th><th className="py-1 text-right font-medium">{tr("Agora")}</th><th className="py-1 text-right font-medium">{tr("Antes")}</th><th className="py-1 text-right font-medium">{tr("Variação")}</th></tr></thead>
                  <tbody>
                    {s.compare.map((c) => {
                      const up = c.delta.pct !== null && c.delta.pct > 0, down = c.delta.pct !== null && c.delta.pct < 0;
                      const bad = BAD_UP.has(c.key) ? up : false, good = BAD_UP.has(c.key) ? down : false;
                      return (
                        <tr key={c.key} className="border-t border-kumo-line">
                          <td className="py-2">{tr(CMP_LABEL[c.key] ?? c.key)}</td>
                          <td className="py-2 text-right tabular-nums">{fmtN(c.delta.cur)}</td>
                          <td className="py-2 text-right tabular-nums text-kumo-subtle">{fmtN(c.delta.prev)}</td>
                          <td className="py-2 text-right tabular-nums" style={{ color: bad ? "#f87171" : good ? "#4ade80" : undefined }}>
                            {c.delta.pct === null ? "—" : `${up ? "▲" : down ? "▼" : "="} ${Math.abs(c.delta.pct).toFixed(0)}%`}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </Section>
          )}
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2"><Section title={tr("Evolução das tentativas de ataque")} description={tr("por dia: verde = barradas, vermelho = chegaram sem bloqueio")}><div className="p-4"><Bars daily={data.daily} /></div></Section></div>
            <Section title={tr("De onde vêm as tentativas")}>
              <div className="flex flex-col gap-3 p-4">
                {s.countries.length === 0 && <Text variant="secondary" size="sm">{tr("Sem eventos no período.")}</Text>}
                {s.countries.map((c) => (
                  <div key={c.name}>
                    <div className="flex justify-between text-sm"><span>{c.name}</span><span className="text-kumo-subtle">{(c.share * 100).toFixed(0)}%</span></div>
                    <div className="h-2 overflow-hidden rounded bg-kumo-line"><div className="h-full" style={{ width: `${c.share * 100}%`, background: "#f6821f" }} /></div>
                  </div>
                ))}
              </div>
            </Section>
          </div>
          <div className="grid gap-4 lg:grid-cols-3">
            <div className="lg:col-span-2">
              <Section title={tr("O que merece atenção")} description={tr("em linguagem direta, com a ação sugerida")}>
                <div className="flex flex-col divide-y divide-kumo-line px-4">
                  {s.attention.map((a, i) => (
                    <div key={i} className="flex gap-3 py-3">
                      <div className="flex h-7 w-7 flex-none items-center justify-center rounded-lg text-sm font-bold" style={{ background: LEVEL[a.level].bg, color: LEVEL[a.level].fg }}>{LEVEL[a.level].mark}</div>
                      <div><div className="text-sm font-semibold text-kumo-strong">{a.title}</div><div className="text-sm text-kumo-subtle">{a.detail}</div></div>
                    </div>
                  ))}
                </div>
              </Section>
            </div>
            <Section title={tr("Saúde por domínio")}>
              <div className="flex flex-col divide-y divide-kumo-line px-4">
                {s.domains.length === 0 && <div className="py-3"><Text variant="secondary" size="sm">{tr("Sem dados no período.")}</Text></div>}
                {s.domains.map((z) => (
                  <div key={z.zone} className="flex items-center justify-between gap-2 py-2.5">
                    <span className="truncate text-sm">{z.zone}</span>
                    <span className="flex items-center gap-2"><span className="text-xs text-kumo-subtle">{pctTxt(z.efficacy)}</span>
                      <Badge variant={z.status === "ok" ? "green" : z.status === "attention" ? "orange" : "red"}>{z.status === "ok" ? tr("Protegido") : z.status === "attention" ? tr("Atenção") : tr("Crítico")}</Badge></span>
                  </div>
                ))}
              </div>
            </Section>
          </div>
          <Banner variant="default" title={tr("Como é calculado")} description={tr("Resumo feito com os eventos de segurança que o painel já guarda (amostrados pela Cloudflare). Nenhum dado novo é coletado.")} />
        </>
      )}
    </div>
  );
}
