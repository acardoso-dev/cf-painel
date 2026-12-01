// Dados extras da Cloudflare: consultas DNS, autenticação de e-mail (SPF/DMARC/DKIM) e Turnstile.

import { useState } from "react";
import { Badge, Banner, Select, Text } from "@cloudflare/kumo";
import { api, fmtN } from "./lib";
import { BarList, ErrorBanner, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { tr } from "./i18n";

const HOURS = () => ({ "6": tr("6 horas"), "24": tr("24 horas"), "72": tr("3 dias"), "168": tr("7 dias") });
type KC = { key: string; n: number };

export function DnsQueries({ zoneId }: { zoneId: string }) {
  const [hours, setHours] = useState("24");
  const { data, error, loading } = useApi(() => api<{ total: number; byCode: KC[]; byType: KC[]; topNames: KC[]; nxdomain: KC[] }>(`/api/zones/${zoneId}/dns-queries?hours=${hours}`), [zoneId, hours]);
  const nx = data?.byCode.find((c) => c.key === "NXDOMAIN")?.n ?? 0;
  const nxShare = data && data.total ? nx / data.total : 0;
  return (
    <Section title={tr("Consultas DNS (quem pergunta pelo seu domínio)")} description={tr("Leitura direta da Cloudflare. Muito NXDOMAIN costuma ser enumeração de subdomínios ou registro esquecido.")}>
      <div className="flex flex-col gap-3 p-4">
        <div className="flex justify-end"><Select label={tr("Período")} value={hours} items={HOURS()} onValueChange={(v) => setHours(String(v))} /></div>
        {loading && !data && <Loading />}
        {error && <ErrorBanner message={error} />}
        {data && (
          <>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Kpi label={tr("Consultas")} value={fmtN(data.total)} />
              <Kpi label="NXDOMAIN" value={fmtN(nx)} sub={tr("{0}% das consultas", [(nxShare * 100).toFixed(1)])} />
              <Kpi label={tr("Tipo mais pedido")} value={data.byType[0]?.key ?? "—"} sub={data.byType[0] ? fmtN(data.byType[0].n) : undefined} />
              <Kpi label={tr("Nome mais consultado")} value={<span className="text-base break-all">{data.topNames[0]?.key ?? "—"}</span>} />
            </div>
            {nxShare > 0.05 && <Banner variant="default" title={tr("NXDOMAIN acima de 5%")} description={tr("Confira a lista de nomes inexistentes abaixo: se forem admin, vpn, dev ou staging, alguém pode estar procurando subdomínios.")} />}
            <div className="grid gap-3 lg:grid-cols-2">
              <BarList title={tr("Resposta")} rows={data.byCode} />
              <BarList title={tr("Tipo de consulta")} rows={data.byType} />
              <BarList title={tr("Nomes mais consultados")} rows={data.topNames} />
              <BarList title={tr("Nomes inexistentes (NXDOMAIN)")} rows={data.nxdomain} />
            </div>
          </>
        )}
      </div>
    </Section>
  );
}

interface Mail {
  zone: string; score: number;
  spf: { level: string; record: string | null; policy: string | null; issues: string[] };
  dmarc: { level: string; record: string | null; policy: string | null; pct: number | null; rua: string[]; issues: string[] };
  dkim: { level: string; selectors: string[] };
  mx: { count: number; hosts: string[] };
}
const LV: Record<string, ["green" | "orange" | "red" | "neutral", string]> = { ok: ["green", "OK"], warn: ["orange", "Atenção"], bad: ["red", "Fraco"], none: ["neutral", "Ausente"] };
const Lvl = ({ l }: { l: string }) => <Badge variant={LV[l][0]}>{tr(LV[l][1])}</Badge>;

export function MailAuth({ zoneId }: { zoneId: string }) {
  const { data, error, loading } = useApi(() => api<Mail>(`/api/zones/${zoneId}/mail-auth`), [zoneId]);
  return (
    <Section title={tr("Autenticação de e-mail (SPF, DMARC e DKIM)")} description={tr("Lido dos registros DNS que o painel já guarda. Protege contra e-mail falso usando o seu domínio.")}>
      <div className="flex flex-col gap-3 p-4">
        {loading && !data && <Loading />}
        {error && <ErrorBanner message={error} />}
        {data && (
          <>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <Kpi label={tr("Nota")} value={`${data.score}/100`} />
              <Kpi label="SPF" value={<Lvl l={data.spf.level} />} sub={data.spf.policy ?? undefined} />
              <Kpi label="DMARC" value={<Lvl l={data.dmarc.level} />} sub={data.dmarc.policy ? `p=${data.dmarc.policy}` : undefined} />
              <Kpi label="DKIM" value={<Lvl l={data.dkim.level} />} sub={data.dkim.selectors.length ? data.dkim.selectors.join(", ") : tr("nenhum seletor")} />
            </div>
            {[["SPF", data.spf.record, data.spf.issues], ["DMARC", data.dmarc.record, data.dmarc.issues]].map(([name, rec, issues]) => (
              <div key={name as string} className="rounded-xl border border-kumo-line p-3">
                <Text variant="secondary" size="xs">{name as string}</Text>
                <div className="mt-1 break-all">{rec ? <Mono>{rec as string}</Mono> : <span className="text-kumo-subtle">{tr("Nenhum registro encontrado.")}</span>}</div>
                {(issues as string[]).length > 0 && <ul className="mt-2 list-disc pl-5 text-sm text-kumo-subtle">{(issues as string[]).map((i) => <li key={i}>{tr(i)}</li>)}</ul>}
              </div>
            ))}
            {data.mx.count === 0 && <Banner variant="default" title={tr("Sem registro MX")} description={tr("Este domínio não recebe e-mail. Se também não envia, o ideal é SPF '-all' e DMARC 'reject'.")} />}
          </>
        )}
      </div>
    </Section>
  );
}

const EVENT_PT: Record<string, string> = { challenge_issued: "Desafios emitidos", challenge_solved: "Resolvidos", challenge_failed: "Falharam", challenge_abandoned: "Abandonados" };

export function Turnstile({ zoneId }: { zoneId: string }) {
  const [hours, setHours] = useState("24");
  const { data, error, loading } = useApi(() => api<{ events: KC[]; solveRate: number | null }>(`/api/zones/${zoneId}/turnstile?hours=${hours}`), [zoneId, hours]);
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <Text variant="secondary" size="sm">{tr("Desafios Turnstile da conta (todos os widgets). Mostra se o desafio está pegando robôs sem atrapalhar pessoas.")}</Text>
        <Select label={tr("Período")} value={hours} items={HOURS()} onValueChange={(v) => setHours(String(v))} />
      </div>
      {loading && !data && <Loading />}
      {error && <ErrorBanner message={error} />}
      {data && (data.events.length === 0
        ? <Banner variant="default" title={tr("Sem dados de Turnstile")} description={tr("Nenhum desafio no período, ou a conta não usa Turnstile.")} />
        : (
          <>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              {data.events.slice(0, 3).map((e) => <Kpi key={e.key} label={tr(EVENT_PT[e.key] ?? e.key)} value={fmtN(e.n)} />)}
              <Kpi label={tr("Taxa de resolução")} value={data.solveRate === null ? "—" : `${(data.solveRate * 100).toFixed(1)}%`} sub={tr("resolvidos ÷ emitidos")} />
            </div>
            <BarList title={tr("Eventos por tipo")} rows={data.events.map((e) => ({ key: tr(EVENT_PT[e.key] ?? e.key), n: e.n }))} />
          </>
        ))}
    </div>
  );
}
