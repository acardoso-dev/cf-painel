// Linha do tempo cronológica de eventos, filtrável por IP e ASN.
// Aparece como aba dedicada e, em modo compacto, como gaveta na investigação de IP.

import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Input, Select, Text } from "@cloudflare/kumo";
import { MagnifyingGlassIcon, XIcon } from "@phosphor-icons/react";
import { ACTION_LABELS, actionClass, api, fmtDt, fmtN, qs, type ActionClass } from "./lib";
import { actionColor, FlowTimeline } from "./charts";
import { ActionBadge, ErrorBanner, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { tr, locale } from "./i18n";

interface Ev {
  datetime: string; ip: string; asn: string | null; asn_desc: string | null; country: string | null; host: string | null; method: string | null; path: string | null;
  action: string; source: string | null; rule_id: string | null; description: string | null; edge_status: number | null; origin_status: number | null;
  user_agent: string | null; hunt_flags: number | null; mitre: string | null; hunt_match: string | null;
}
interface TL {
  hours: number; bucketSeconds: number; filters: { ip: string | null; asn: string | null; action: string | null };
  totals: { events: number; ips: number; asns: number; mitigated: number; first: string | null; last: string | null };
  truncated: boolean; series: { t: string; action: string; n: number }[]; events: Ev[];
}

const ACTIONS: Record<string, string> = { "": tr("Todas as ações"), block: "block", managed_challenge: "managed_challenge", challenge: "challenge", js_challenge: "js_challenge", log: "log", skip: "skip", allow: "allow" };
const CLASSES: ActionClass[] = ["block", "challenge", "log", "allow", "other"];
const hhmm = (s: string) => new Date(s).toLocaleTimeString(locale(), { hour: "2-digit", minute: "2-digit", second: "2-digit" });
const dayOf = (s: string) => new Date(s).toLocaleDateString(locale(), { weekday: "long", day: "2-digit", month: "long" });

/** Linha do tempo em "rio" (área empilhada e suavizada), no estilo de monitores de tráfego como o GlassWire. */
function FlowHistogram({ series, dark }: { series: TL["series"]; dark: boolean }) {
  const flow = useMemo(() => {
    const times = [...new Set(series.map((r) => Date.parse(r.t)))].sort((a, b) => a - b);
    const acc = Object.fromEntries(CLASSES.map((c) => [c, new Map<number, number>()])) as Record<ActionClass, Map<number, number>>;
    for (const r of series) { const t = Date.parse(r.t); const c = actionClass(r.action); acc[c].set(t, (acc[c].get(t) ?? 0) + r.n); }
    return CLASSES.filter((c) => acc[c].size > 0).map((c) => ({
      name: ACTION_LABELS[c], color: actionColor(c, dark),
      data: times.map((t) => [t, acc[c].get(t) ?? 0] as [number, number]),
    }));
  }, [series, dark]);
  return <FlowTimeline series={flow} dark={dark} height={160} />;
}

export function Timeline({ zoneId, hours, dark = true, onInvestigate, fixedIp, compact }: {
  zoneId: string; hours: number; dark?: boolean; onInvestigate?: (ip: string) => void; fixedIp?: string; compact?: boolean;
}) {
  const [ip, setIp] = useState(fixedIp ?? "");
  const [asn, setAsn] = useState("");
  const [action, setAction] = useState("");
  const [draftIp, setDraftIp] = useState(fixedIp ?? "");
  const [draftAsn, setDraftAsn] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  useEffect(() => { if (fixedIp !== undefined) { setIp(fixedIp); setDraftIp(fixedIp); } }, [fixedIp]);

  const { data, error, loading } = useApi(
    () => api<TL>(`/api/zones/${zoneId}/timeline${qs({ hours, ip: ip || undefined, asn: asn || undefined, action: action || undefined, limit: compact ? 120 : 300 })}`),
    [zoneId, hours, ip, asn, action],
  );
  const apply = () => { setIp(draftIp.trim()); setAsn(draftAsn.trim().replace(/^AS/i, "")); };
  const clear = () => { setDraftIp(fixedIp ?? ""); setDraftAsn(""); setIp(fixedIp ?? ""); setAsn(""); setAction(""); };
  const pickIp = (v: string) => { if (fixedIp !== undefined) return; setDraftIp(v); setIp(v); };
  const pickAsn = (v: string) => { setDraftAsn(v); setAsn(v); };

  const days = useMemo(() => {
    const out: { day: string; rows: Ev[] }[] = [];
    for (const e of data?.events ?? []) {
      const d = dayOf(e.datetime);
      if (!out.length || out[out.length - 1].day !== d) out.push({ day: d, rows: [] });
      out[out.length - 1].rows.push(e);
    }
    return out;
  }, [data]);

  const filtersOn = (fixedIp === undefined && ip) || asn || action;
  return (
    <div className="flex flex-col gap-4">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); apply(); }}>
        {fixedIp === undefined && (
          <div className="w-60"><Input size="sm" className="w-full" aria-label={tr("Filtrar por IP")} placeholder={tr("Filtrar por IP")} value={draftIp} onChange={(e) => setDraftIp(e.target.value)} /></div>
        )}
        <div className="w-44"><Input size="sm" className="w-full" aria-label={tr("Filtrar por ASN")} placeholder={tr("ASN (ex.: 15169)")} value={draftAsn} onChange={(e) => setDraftAsn(e.target.value)} /></div>
        <Select aria-label={tr("Ação")} className="w-48" value={action} onValueChange={(v) => setAction(v ?? "")} items={ACTIONS} />
        <Button type="submit" size="sm" variant="primary" icon={<MagnifyingGlassIcon />}>{tr("Filtrar")}</Button>
        {filtersOn ? <Button type="button" size="sm" variant="ghost" icon={<XIcon />} onClick={clear}>{tr("Limpar")}</Button> : null}
        <Text variant="secondary" size="xs">{tr("Clique em um IP ou ASN da lista para filtrar.")}</Text>
      </form>

      {loading && !data ? <Loading /> : error ? <ErrorBanner message={error} /> : data && (
        <>
          {!compact && (
            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              <Kpi label={tr("Eventos")} value={fmtN(data.totals.events)} sub={data.totals.first ? `${fmtDt(data.totals.first)} → ${fmtDt(data.totals.last)}` : undefined} />
              <Kpi label={tr("IPs distintos")} value={fmtN(data.totals.ips)} />
              <Kpi label={tr("ASNs distintos")} value={fmtN(data.totals.asns)} />
              <Kpi label={tr("Mitigados")} value={fmtN(data.totals.mitigated)} sub={data.totals.events ? tr("{0}% do total", [Math.round((Number(data.totals.mitigated || 0) / data.totals.events) * 100)]) : undefined} />
            </div>
          )}
          <Section title={tr("Volume no período")} description={filtersOn ? `Filtro: ${[ip && `IP ${ip}`, asn && tr("AS{0}", [asn]), action].filter(Boolean).join(" · ")}` : undefined}>
            <FlowHistogram series={data.series} dark={dark} />
          </Section>
          <Section title={tr("Eventos em ordem cronológica (mais recentes primeiro)")} flush
            description={data.truncated ? tr("Mostrando os {0} mais recentes. Refine por IP, ASN ou ação para ver o restante.", [data.events.length]) : undefined}>
            {data.events.length === 0 ? <div className="px-4 py-4"><Text variant="secondary" size="sm">{tr("Nenhum evento para este filtro e período.")}</Text></div> : (
              <ol className="px-4 pb-4">
                {days.map((d) => (
                  <li key={d.day}>
                    <div className="sticky top-0 z-10 bg-kumo-base/90 py-2 backdrop-blur"><Text variant="secondary" size="xs" bold>{d.day}</Text></div>
                    <ul className="ml-1.5 border-l border-kumo-line">
                      {d.rows.map((e, i) => {
                        const k = `${e.datetime}-${e.ip}-${i}`;
                        const cls = actionClass(e.action);
                        return (
                          <li key={k} className="relative py-1.5 pl-5">
                            <span className="absolute -left-[5px] top-3 size-2.5 rounded-full ring-2 ring-kumo-base" style={{ background: actionColor(cls, dark) }} />
                            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                              <span className="w-[68px] shrink-0 font-mono text-xs tabular-nums text-kumo-subtle" title={fmtDt(e.datetime)}>{hhmm(e.datetime)}</span>
                              <ActionBadge action={e.action} />
                              <button type="button" className="font-mono text-xs text-kumo-link hover:underline" onClick={() => pickIp(e.ip)} title={tr("Filtrar por este IP")}>{e.ip}</button>
                              {e.asn ? <button type="button" className="text-xs text-kumo-link hover:underline" onClick={() => pickAsn(e.asn!)} title={e.asn_desc ?? tr("Filtrar por este ASN")}>{tr("AS")}{e.asn}</button> : null}
                              {e.country ? <Badge variant="neutral">{e.country}</Badge> : null}
                              <Mono className="min-w-0 max-w-full truncate text-xs">{e.method} {e.host}{e.path}</Mono>
                              {e.edge_status ? <Text variant="secondary" size="xs">{e.edge_status}</Text> : null}
                              <button type="button" className="text-xs text-kumo-subtle hover:text-kumo-default" onClick={() => setOpen(open === k ? null : k)}>{open === k ? "ocultar" : "detalhes"}</button>
                            </div>
                            {open === k && (
                              <div className="mt-1.5 grid gap-1 rounded-md bg-kumo-tint p-3 text-xs">
                                <div><span className="text-kumo-subtle">{tr("Regra:")} </span>{e.description || e.rule_id || e.source || "—"} {e.source ? <span className="text-kumo-subtle">({e.source})</span> : null}</div>
                                <div><span className="text-kumo-subtle">{tr("ASN:")} </span>{e.asn ? tr("AS{0} {1}", [e.asn, e.asn_desc ?? ""]) : "—"}</div>
                                <div><span className="text-kumo-subtle">{tr("User-Agent:")} </span><Mono>{e.user_agent || "—"}</Mono></div>
                                {e.mitre ? <div><span className="text-kumo-subtle">{tr("MITRE:")} </span>{e.mitre}</div> : null}
                                {e.hunt_match ? <div><span className="text-kumo-subtle">{tr("Casou:")} </span><Mono>{e.hunt_match}</Mono></div> : null}
                                {onInvestigate && !compact ? <div><Button size="xs" variant="secondary" onClick={() => onInvestigate(e.ip)}>{tr("Investigar")} {e.ip}</Button></div> : null}
                              </div>
                            )}
                          </li>
                        );
                      })}
                    </ul>
                  </li>
                ))}
              </ol>
            )}
          </Section>
        </>
      )}
    </div>
  );
}
