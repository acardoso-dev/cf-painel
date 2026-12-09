// Fila e página de incidentes, no espírito do Microsoft Defender XDR.
import { IncidentChat, IncidentExtras } from "./Soc";
import { KanbanBoard } from "./Kanban";
import { useEffect, useMemo, useState } from "react";
import {
  Badge, Banner, Button, ClipboardText, Empty, Grid, Input, LayerCard, Select, Tabs, Text, useKumoToastManager,
} from "@cloudflare/kumo";
import {
  ArrowLeftIcon, ArrowsClockwiseIcon, ChatCircleTextIcon, InfoIcon, ShieldWarningIcon, SirenIcon,
} from "@phosphor-icons/react";
import { ACTION_LABELS, actionClass, api, fmtDt, fmtN, markFresh, qs, type ActionClass, type Filters } from "./lib";
import { INCIDENT_BULK_MAX } from "../../shared/util";
import { ActionBadge, DataTable, ErrorBanner, Heat, IpLink, Kpi, Loading, Mono, Section, SeverityBadge, pct, useAnalyst, useApi } from "./ui";
import { MultiSeries, SankeyFlow, actionColor, type SankeyData } from "./charts";
import { RepBadge, useReputation } from "./Reputation";
import { BulkBlockDialog, IpRuleDialog, useCanWrite } from "./write";
import { tr } from "./i18n";

interface Incident {
  id: number; zone_id: string; zone_name: string; kind: "ip" | "campaign"; corr_key: string; title: string; severity: string;
  status: "new" | "active" | "resolved"; classification: string | null; assigned_to: string | null;
  first_seen: string; last_seen: string; events: number; mitigated: number; not_mitigated: number; exposed: number;
  ip_count: number; ips: string[]; hosts: string[]; techniques: string | string[]; asn: string | null; asn_desc: string | null;
  country: string | null; tool: string | null;
}

const STATUS_PT: Record<string, string> = { new: tr("Novo"), active: tr("Em andamento"), resolved: tr("Resolvido") };
const STATUS_VARIANT: Record<string, "info" | "warning" | "success"> = { new: "info", active: "warning", resolved: "success" };
const CLASS_PT: Record<string, string> = { none: tr("Sem classificação"), true_positive: tr("Verdadeiro positivo"), false_positive: tr("Falso positivo"), informational: tr("Informativo") };
const VERDICT_PT: Record<string, string> = { none: "—", malicious: "Malicioso", suspicious: "Suspeito", clean: "Limpo" };
const techList = (t: string | string[]) => (Array.isArray(t) ? t : String(t || "").split(",").filter(Boolean));

// markFresh: agora que /api/incidents* passa pelo cache de resposta (5 min, mesmo ciclo da sincronização),
// toda ação própria força ?fresh=1 nas próximas leituras por alguns segundos, pra não esconder o que o
// analista acabou de fazer (ver withCache em usage.ts e o uso de freshUntil em lib.ts).
const patch = (id: number, body: Record<string, unknown>) =>
  api(`/api/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } }).then((r) => { markFresh(); return r; });

const bulkPatch = (ids: number[], body: Record<string, unknown>) =>
  api<{ ok: boolean; changed: number; denied: number[]; total: number; evidencePending: number }>("/api/incidents/bulk", { method: "PATCH", body: JSON.stringify({ ids, ...body }), headers: { "Content-Type": "application/json" } }).then((r) => { markFresh(); return r; });

export function Incidents({ zoneId, dark, onInvestigate, onFilter, openId }: {
  zoneId: string; dark: boolean; onInvestigate: (ip: string) => void; onFilter: (f: Filters, hours?: number) => void;
  /** Vem do link de um alerta (ver parseDeepLink em App.tsx) — abre esse incidente direto, sem passar pela lista. */
  openId?: number | null;
}) {
  const analyst = useAnalyst();
  const [selected, setSelected] = useState<number | null>(null);
  useEffect(() => { if (openId) setSelected(openId); }, [openId]);
  const [status, setStatus] = useState("open");
  const [kind, setKind] = useState("all");
  const [reload, setReload] = useState(0);
  const [busy, setBusy] = useState(false);
  const [view, setView] = useState<"list" | "kanban">(() => { try { return localStorage.getItem("incidents-view") === "kanban" ? "kanban" : "list"; } catch { return "list"; } });
  const [sel, setSel] = useState<Set<number>>(new Set());
  const [bulkStatus, setBulkStatus] = useState("active");
  const [bulkBusy, setBulkBusy] = useState(false);
  const toasts = useKumoToastManager();

  const { data, error, loading } = useApi(
    () => api<Incident[]>(`/api/incidents${qs({ zone: zoneId, status: view === "kanban" ? "" : status === "all" ? "" : status, kind: kind === "all" ? "" : kind, days: 30 })}`),
    [zoneId, status, kind, reload, view],
  );
  const sla = useApi(() => api<{ slaAckMinutes: number }>("/api/soc/metrics?days=7"), []);
  const setV = (v: "list" | "kanban") => { setView(v); try { localStorage.setItem("incidents-view", v); } catch { /* ignore */ } };

  if (selected) {
    return <IncidentPage id={selected} dark={dark} onBack={() => { setSelected(null); setReload((r) => r + 1); }}
      onOpen={setSelected} onInvestigate={onInvestigate} onFilter={onFilter} />;
  }

  const correlate = async () => {
    setBusy(true);
    try {
      const r = await api<{ result: Record<string, { created?: number; updated?: number } | string> }>("/api/incidents/correlate", { method: "POST" });
      markFresh();
      const tot = Object.values(r.result).reduce((a: { c: number; u: number }, v) => typeof v === "object" ? { c: a.c + (v.created || 0), u: a.u + (v.updated || 0) } : a, { c: 0, u: 0 });
      toasts.add({ title: tr("Correlação concluída"), description: tr("{0} incidente(s) novo(s), {1} atualizado(s).", [tot.c, tot.u]) });
      setReload((x) => x + 1);
    } catch (e) { toasts.add({ title: tr("Falha na correlação"), description: (e as Error).message }); }
    finally { setBusy(false); }
  };

  const rows = data || [];
  const open = rows.filter((r) => r.status !== "resolved");
  const bySev = (s: string) => open.filter((r) => r.severity === s).length;
  const atLimit = sel.size >= INCIDENT_BULK_MAX;
  // O Worker recusa lotes acima do limite: a tela para a seleção ali e avisa, em vez de falhar no envio.
  const toggleSel = (id: number) => {
    if (!sel.has(id) && atLimit) {
      toasts.add({ title: tr("Limite da seleção atingido"), variant: "error",
        description: tr("A ação em lote aceita até {0} incidentes. Aplique a ação ou desmarque algum para selecionar outro.", [INCIDENT_BULK_MAX]) });
      return;
    }
    setSel((s) => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n; });
  };
  const applyBulk = async () => {
    setBulkBusy(true);
    try {
      const r = await bulkPatch([...sel], { status: bulkStatus });
      const done = tr("{0} de {1} incidente(s) atualizado(s).", [r.changed, r.total]);
      // O lote preserva evidências só dos primeiros resolvidos; os demais têm o botão no próprio incidente.
      const pending = r.evidencePending ? " " + tr("Evidências não preservadas em {0}: use \"Preservar evidências\" em cada um.", [r.evidencePending]) : "";
      toasts.add({ title: tr("Ação em lote concluída"), description: done + pending });
      setSel(new Set()); setReload((x) => x + 1);
    } catch (e) { toasts.add({ title: tr("Falha na ação em lote"), description: (e as Error).message }); }
    finally { setBulkBusy(false); }
  };
  const exportCsv = () => {
    window.location.href = `/api/incidents.csv${qs({ zone: zoneId, status: status === "all" ? "" : status, kind: kind === "all" ? "" : kind, days: 30 })}`;
  };

  return (
    <div className="flex flex-col gap-4">
      <Text variant="secondary" size="sm">
        {tr("Incidentes agrupam eventos correlacionados em dois critérios:")} <b>{tr("por IP atacante")}</b> {tr("e por")} <b>{tr("campanha")}</b> {tr("(mesmo ASN e mesma ferramenta vindo de 3+ IPs). A correlação roda a cada hora; IPs que já estão numa campanha só ganham incidente próprio quando Críticos ou Altos.")}
      </Text>

      <Grid variant="4up" gap="sm">
        <Kpi label={tr("Abertos")} value={fmtN(open.length)} sub={tr("{0} novos, sem triagem", [open.filter((r) => r.status === "new").length])} />
        <Kpi label={tr("Críticos")} value={fmtN(bySev("Crítica"))} sub={tr("payload não mitigado ou origem 2xx")} />
        <Kpi label={tr("Altos")} value={fmtN(bySev("Alta"))} sub={tr("sondagem sensível não mitigada")} />
        <Kpi label={tr("Campanhas")} value={fmtN(open.filter((r) => r.kind === "campaign").length)} sub={tr("vários IPs, mesma origem")} />
      </Grid>

      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant={view === "list" ? "primary" : "secondary"} onClick={() => setV("list")}>{tr("Fila")}</Button>
        <Button size="sm" variant={view === "kanban" ? "primary" : "secondary"} onClick={() => setV("kanban")}>Kanban</Button>
        {view === "list" && <Select aria-label={tr("Status")} size="sm" className="w-44" value={status} onValueChange={(v) => setStatus(String(v))}
          items={{ open: tr("Abertos"), new: tr("Novos"), active: tr("Em andamento"), resolved: tr("Resolvidos"), all: tr("Todos") }} />}
        <Select aria-label={tr("Tipo")} size="sm" className="w-44" value={kind} onValueChange={(v) => setKind(String(v))}
          items={{ all: "IP e campanhas", ip: tr("Por IP"), campaign: "Campanhas" }} />
        <div className="flex-1" />
        {view === "list" && <Button size="sm" variant="secondary" onClick={exportCsv}>{tr("Exportar CSV")}</Button>}
        {analyst && <Button size="sm" variant="secondary" icon={<ArrowsClockwiseIcon />} loading={busy} onClick={correlate}>{tr("Correlacionar agora")}</Button>}
      </div>

      {view === "list" && analyst && sel.size > 0 && (
        <Banner variant={atLimit ? "alert" : "default"} title={tr("{0} de {1} incidente(s) selecionado(s)", [sel.size, INCIDENT_BULK_MAX])} description={
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <Select aria-label={tr("Novo status")} size="sm" className="w-44" value={bulkStatus} onValueChange={(v) => setBulkStatus(String(v))}
              items={{ new: STATUS_PT.new, active: STATUS_PT.active, resolved: STATUS_PT.resolved }} />
            <Button size="sm" variant="primary" loading={bulkBusy} onClick={applyBulk}>{tr("Aplicar a todos")}</Button>
            <Button size="sm" variant="secondary" onClick={() => setSel(new Set())}>{tr("Limpar seleção")}</Button>
            {atLimit && <Text size="sm">{tr("Limite atingido: desmarque algum incidente para selecionar outro.")}</Text>}
          </div>
        } />
      )}

      {error ? <ErrorBanner message={error} /> : loading && !data ? <Loading /> : rows.length === 0 ? (
        <LayerCard>
          <Empty icon={<SirenIcon size={44} />} title={tr("Nenhum incidente")} description={tr("Nenhum incidente com esse filtro nos últimos 30 dias.")} />
        </LayerCard>
      ) : view === "kanban" ? (
        <KanbanBoard rows={rows as never} slaMinutes={sla.data?.slaAckMinutes ?? 30} onOpen={setSelected} onChanged={() => setReload((x) => x + 1)} />
      ) : (
        <Section title={tr("Fila de incidentes (30 dias)")} flush>
          <DataTable
            search
            rows={rows}
            onRow={(r) => setSelected(r.id)}
            cols={[
              ...(analyst ? [{ key: "sel", label: "", filter: false, render: (r: Incident) => (
                <input type="checkbox" checked={sel.has(r.id)} onClick={(e) => e.stopPropagation()} onChange={() => toggleSel(r.id)} />
              ) }] : []),
              { key: "severity", label: tr("Severidade"), render: (r) => <SeverityBadge s={r.severity} /> },
              { key: "title", label: tr("Incidente"), className: "max-w-[30rem] whitespace-normal", render: (r) => (
                <div>
                  <div className="font-medium">{r.title}</div>
                  <div className="text-xs text-kumo-subtle">#{r.id} · {r.kind === "ip" ? tr("por IP") : `campanha · ${r.ip_count} IPs`} · {r.hosts.slice(0, 2).join(", ")}{r.hosts.length > 2 ? ` +${r.hosts.length - 2}` : ""}</div>
                </div>), text: (r) => `${r.title} ${r.ips.join(" ")} ${r.hosts.join(" ")}` },
              { key: "status", label: tr("Status"), render: (r) => <Badge variant={STATUS_VARIANT[r.status]} appearance="dot">{STATUS_PT[r.status]}</Badge> },
              { key: "techniques", label: tr("MITRE"), render: (r) => <div className="flex flex-wrap gap-1">{techList(r.techniques).map((t) => <Badge key={t} variant="outline">{t}</Badge>)}</div> },
              { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
              { key: "not_mitigated", label: tr("Não mitigados"), num: true, render: (r) => <Heat n={r.not_mitigated} max={r.events} /> },
              { key: "assigned_to", label: tr("Responsável"), render: (r) => r.assigned_to || <span className="text-kumo-subtle">—</span> },
              { key: "last_seen", label: tr("Última atividade"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.last_seen)}</span> },
            ]}
          />
        </Section>
      )}
    </div>
  );
}

// ===================================================================== página do incidente

interface Detail {
  incident: Incident & { techniques: string[] };
  bucket: "hour" | "10min";
  alerts: { rule_id: string; title: string; source: string; actions: string; mitre: string | null; events: number; ips: number; hosts: number; mitigated: number; suspicious: number; exposed: number; first: string; last: string }[];
  timeline: { bucket: string; action: string; n: number }[];
  graph: SankeyData;
  assets: { key: string; n: number; mitigated: number; origin_2xx: number; paths: number }[];
  paths: { host: string; path: string; n: number; mitigated: number; origin_2xx: number; matched: string | null }[];
  evidence: {
    ips: { value: string; n: number; country: string; asn: string; mitigated: number; suspicious: number; first: string; last: string }[];
    uris: { value: string; n: number; matched: string | null; mitigated: number; origin_2xx: number }[];
    uas: { value: string; n: number; ips: number }[];
  };
  verdicts: { entity_type: string; value: string; verdict: string; set_by: string; at: string }[];
  activity: { id: number; at: string; actor: string; type: string; text: string }[];
  similar: { id: number; title: string; severity: string; status: string; kind: string; last_seen: string; events: number; ip_count: number; reason: string }[];
  response: { blockRule: string; note: string };
  techniquesInfo: { id: string; name: string; tactic: string; description: string }[];
}

type PageTab = "story" | "alerts" | "assets" | "evidence" | "activity" | "similar";

function IncidentPage({ id, dark, onBack, onOpen, onInvestigate, onFilter }: {
  id: number; dark: boolean; onBack: () => void; onOpen: (id: number) => void;
  onInvestigate: (ip: string) => void; onFilter: (f: Filters, hours?: number) => void;
}) {
  const analyst = useAnalyst();
  const { can } = useCanWrite();
  const [block, setBlock] = useState<{ target: string; value: string } | null>(null);
  const [bulk, setBulk] = useState(false);
  const [tab, setTab] = useState<PageTab>("story");
  const [reload, setReload] = useState(0);
  const [assignee, setAssignee] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const toasts = useKumoToastManager();
  const { data, error, loading } = useApi(() => api<Detail>(`/api/incidents/${id}`), [id, reload]);
  const reps = useReputation(data?.evidence?.ips?.map((x: { value: string }) => x.value) ?? []);

  const timeline = useMemo(() => {
    if (!data) return { points: [], keys: [] as string[], colors: {} as Record<string, string> };
    const parse = (b: string) => Date.parse(data.bucket === "hour" ? `${b}:00:00Z` : `${b}0:00Z`);
    const acc = new Map<number, Record<string, number>>();
    for (const r of data.timeline) {
      const t = parse(r.bucket);
      const k = ACTION_LABELS[actionClass(r.action)];
      const o = acc.get(t) || {};
      o[k] = (o[k] || 0) + r.n;
      acc.set(t, o);
    }
    const cats = (["block", "challenge", "log", "allow", "other"] as ActionClass[]);
    const keys = cats.map((c) => ACTION_LABELS[c]).filter((k) => [...acc.values()].some((o) => o[k]));
    const colors = Object.fromEntries(cats.map((c) => [ACTION_LABELS[c], actionColor(c, dark)]));
    return { points: [...acc.entries()].sort((a, b) => a[0] - b[0]).map(([t, v]) => ({ t, ...v })), keys, colors };
  }, [data, dark]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  const inc = data.incident;
  const verdictOf = (type: string, value: string) => data.verdicts.find((v) => v.entity_type === type && v.value === value)?.verdict || "none";

  const save = async (body: Record<string, unknown>, msg: string) => {
    try { await patch(id, body); toasts.add({ title: msg }); setReload((r) => r + 1); }
    catch (e) { toasts.add({ title: tr("Não foi possível salvar"), description: (e as Error).message }); }
  };
  const setVerdict = async (entity_type: string, value: string, verdict: string) => {
    try {
      await api(`/api/incidents/${id}/verdict`, { method: "POST", body: JSON.stringify({ entity_type, value, verdict: verdict === "none" ? "" : verdict }), headers: { "Content-Type": "application/json" } });
      markFresh();
      setReload((r) => r + 1);
    } catch (e) { toasts.add({ title: tr("Não foi possível salvar o veredito"), description: (e as Error).message }); }
  };
  const verdictSelect = (type: string, value: string) => (
    <Select aria-label={tr("Veredito")} size="xs" className="w-32" value={verdictOf(type, value)} disabled={!analyst}
      onValueChange={(v) => setVerdict(type, value, String(v))} items={VERDICT_PT} />
  );

  const TABS: { value: PageTab; label: string }[] = [
    { value: "story", label: tr("História do ataque") },
    { value: "alerts", label: `Alertas (${data.alerts.length})` },
    { value: "assets", label: `Ativos (${data.assets.length})` },
    { value: "evidence", label: tr("Evidências e resposta") },
    { value: "activity", label: `Atividades (${data.activity.length})` },
    { value: "similar", label: `Semelhantes (${data.similar.length})` },
  ];

  return (
    <div className="flex flex-col gap-4">
      <div>
        <Button size="sm" variant="ghost" icon={<ArrowLeftIcon />} onClick={onBack}>{tr("Fila de incidentes")}</Button>
      </div>

      <LayerCard>
        <LayerCard.Primary>
          <div className="flex w-full flex-wrap items-start justify-between gap-4">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge s={inc.severity} />
                <Badge variant={STATUS_VARIANT[inc.status]} appearance="dot">{STATUS_PT[inc.status]}</Badge>
                <Badge variant="outline">{inc.kind === "ip" ? tr("Correlação por IP") : `Campanha · ${inc.ip_count} IPs`}</Badge>
                {inc.exposed > 0 && <Badge variant="red">{fmtN(inc.exposed)} {tr("respostas 2xx a requisições suspeitas")}</Badge>}
              </div>
              <div className="mt-2"><Text variant="heading" size="lg" as="h2">#{inc.id} · {inc.title}</Text></div>
              <Text variant="secondary" size="sm">
                {inc.zone_name} · {inc.country || "—"} · {inc.asn ? tr("AS{0} {1}", [inc.asn, inc.asn_desc || ""]) : "ASN desconhecido"}
                {inc.tool ? ` · ferramenta: ${inc.tool}` : ""} {tr("· de")} {fmtDt(inc.first_seen)} a {fmtDt(inc.last_seen)}
              </Text>
            </div>
            <div className="flex flex-wrap items-end gap-2">
              <Select label={tr("Status")} size="sm" className="w-40" value={inc.status} disabled={!analyst}
                onValueChange={(v) => save({ status: v }, tr("Status atualizado"))} items={STATUS_PT} />
              <Select label={tr("Classificação")} size="sm" className="w-48" value={inc.classification || "none"} disabled={!analyst}
                onValueChange={(v) => save({ classification: v === "none" ? "" : v }, tr("Classificação atualizada"))} items={CLASS_PT} />
              <form className="flex items-end gap-1" onSubmit={(e) => { e.preventDefault(); save({ assigned_to: assignee ?? inc.assigned_to ?? "" }, tr("Responsável atualizado")); }}>
                <Input label={tr("Responsável")} size="sm" className="w-44" value={assignee ?? inc.assigned_to ?? ""} placeholder={tr("e-mail ou nome")} disabled={!analyst}
                  onChange={(e) => setAssignee(e.target.value)} />
                <Button type="submit" size="sm" variant="secondary" disabled={!analyst}>{tr("Atribuir")}</Button>
              </form>
            </div>
          </div>
        </LayerCard.Primary>
      </LayerCard>

      <Grid variant="4up" gap="sm">
        <Kpi label={tr("Eventos")} value={fmtN(inc.events)} sub={tr("{0} alerta(s) distintos", [data.alerts.length])} />
        <Kpi label={tr("Mitigados")} value={pct(inc.mitigated, inc.events)} sub={`${fmtN(inc.not_mitigated)} passaram`} />
        <Kpi label={tr("Escopo")} value={`${fmtN(inc.ip_count)} IP · ${fmtN(data.assets.length)} host`} sub={`${fmtN(data.paths.length)} paths distintos`} />
        <Kpi label={tr("MITRE ATT&CK")} value={fmtN(data.techniquesInfo.length)} sub={data.techniquesInfo.map((t) => t.id).join(", ") || "—"} />
      </Grid>

      <div className="overflow-x-auto"><Tabs variant="underline" tabs={TABS} value={tab} onValueChange={(v) => setTab(v as PageTab)} /></div>

      {tab === "story" && (
        <>
          {data.techniquesInfo.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {data.techniquesInfo.map((t) => <Badge key={t.id} variant="orange">{t.tactic} · {t.id} {t.name}</Badge>)}
            </div>
          )}
          <Section title={tr("Grafo do incidente: IP → host → regra → desfecho")}
            description={tr("Como o ataque se espalhou pelos seus hosts e qual regra o tratou. Ramos vermelhos chegaram à origem com 2xx.")}>
            <SankeyFlow data={data.graph} dark={dark} height={Math.min(560, 220 + data.graph.nodes.length * 14)} />
          </Section>
          <Section title={tr("Linha do tempo ({0})", [data.bucket === "hour" ? "por hora" : "a cada 10 min"])}>
            <MultiSeries points={timeline.points} keys={timeline.keys} colors={timeline.colors} dark={dark} type="bar" height={200} yName={tr("Eventos")} />
          </Section>
          <Section title={tr("Alertas em ordem cronológica")} flush>
            <AlertsTable alerts={data.alerts} onFilter={onFilter} />
          </Section>
        </>
      )}

      {tab === "alerts" && (
        <Section title={tr("Alertas (regras e detecções que dispararam)")} flush>
          <AlertsTable alerts={data.alerts} onFilter={onFilter} />
        </Section>
      )}

      {tab === "assets" && (
        <Grid variant="2up" gap="sm">
          <Section title={tr("Hosts atingidos")} flush>
            <DataTable rows={data.assets} cols={[
              { key: "key", label: tr("Host") },
              { key: "n", label: tr("Eventos"), num: true, render: (r) => fmtN(r.n) },
              { key: "paths", label: tr("Paths"), num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.n) },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={r.n} /> },
            ]} />
          </Section>
          <Section title={tr("Paths visados")} flush>
            <DataTable search rows={data.paths} cols={[
              { key: "path", label: tr("Path"), className: "max-w-80 truncate", render: (r) => <span title={`${r.host}${r.path}`}><Mono>{r.path}</Mono><div className="text-xs text-kumo-subtle">{r.host}</div></span>, text: (r) => `${r.host}${r.path}` },
              { key: "n", label: tr("Eventos"), num: true },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.n) },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={1} /> },
            ]} />
          </Section>
        </Grid>
      )}

      {tab === "evidence" && (
        <>
          <BulkBlockDialog open={bulk} onOpenChange={setBulk} zoneId={inc.zone_id} zoneName={inc.zone_name} ips={inc.ips.slice(0, 25)} incidentId={inc.id} onDone={() => setReload((n) => n + 1)} />
          <IpRuleDialog open={!!block} onOpenChange={(o) => !o && setBlock(null)} zoneId={inc.zone_id} zoneName={inc.zone_name}
            initial={block ? { ...block, notes: `Incidente #${inc.id}` } : undefined} incidentId={inc.id} onDone={() => setReload((n) => n + 1)} />
          <Section title={tr("Resposta sugerida")} description={can ? tr("Bloqueie direto daqui (fica no histórico do incidente) ou copie a expressão para uma custom rule.") : data.response.note}>
            <ClipboardText text={data.response.blockRule} />
            <div className="mt-2 flex flex-wrap gap-2">
              {inc.ips.slice(0, 3).map((ip) => <Button key={ip} size="xs" variant="secondary" onClick={() => onInvestigate(ip)}>{tr("Investigar")} {ip}</Button>)}
              <Button size="xs" variant="ghost" onClick={() => onFilter(inc.kind === "ip" ? { ip: inc.ips[0] } : { asn: inc.asn || "" }, 168)}>{tr("Ver eventos (Go hunt)")}</Button>
              {can && inc.kind === "ip" && inc.ips[0] && <Button size="xs" variant="destructive" onClick={() => setBlock({ target: "ip", value: inc.ips[0] })}>{tr("Bloquear")} {inc.ips[0]}</Button>}
              {can && inc.ips.length > 1 && <Button size="xs" variant="destructive" onClick={() => setBulk(true)}>{tr("Bloquear os {0} IPs", [inc.ips.length])}</Button>}
              {can && inc.kind === "campaign" && inc.asn && <Button size="xs" variant="destructive" onClick={() => setBlock({ target: "asn", value: tr("AS{0}", [inc.asn]) })}>{tr("Bloquear AS")}{inc.asn}</Button>}
            </div>
          </Section>
          <Section title={tr("IPs")} flush>
            <DataTable rows={data.evidence.ips} cols={[
              { key: "value", label: tr("IP"), render: (r) => <IpLink ip={r.value} onInvestigate={onInvestigate} /> },
              { key: "verdict", label: tr("Veredito"), render: (r) => verdictSelect("ip", r.value) },
              ...(can ? [{ key: "block", label: "", render: (r: any) => <Button size="xs" variant="ghost" onClick={() => setBlock({ target: "ip", value: r.value })}>{tr("Bloquear")}</Button> }] : []),
              { key: "rep", label: tr("Origem"), filter: false, render: (r) => <RepBadge rep={reps.get(r.value)} /> },
              { key: "country", label: tr("País") },
              { key: "asn", label: tr("ASN"), render: (r) => r.asn ? tr("AS{0}", [r.asn]) : "—" },
              { key: "n", label: tr("Eventos"), num: true },
              { key: "suspicious", label: tr("Suspeitos"), num: true, render: (r) => <Heat n={r.suspicious} max={r.n} /> },
              { key: "mitigated", label: tr("% mitigado"), num: true, render: (r) => pct(r.mitigated, r.n) },
            ]} />
          </Section>
          <Section title={tr("URIs suspeitas")} flush>
            <DataTable rows={data.evidence.uris} empty={tr("Nenhuma URI com sinal de ataque.")} cols={[
              { key: "value", label: tr("URI"), className: "max-w-[28rem] truncate", render: (r) => <span title={r.value}><Mono>{r.value}</Mono></span> },
              { key: "verdict", label: tr("Veredito"), render: (r) => verdictSelect("uri", r.value) },
              { key: "matched", label: tr("Casou"), className: "max-w-56 truncate", render: (r) => <Mono className="text-kumo-subtle">{r.matched}</Mono> },
              { key: "n", label: tr("Eventos"), num: true },
              { key: "origin_2xx", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.origin_2xx} max={1} /> },
            ]} />
          </Section>
          <Section title={tr("User-agents")} flush>
            <DataTable rows={data.evidence.uas} cols={[
              { key: "value", label: tr("User-agent"), className: "max-w-[30rem] truncate", render: (r) => <span title={r.value}><Mono>{r.value || "(vazio)"}</Mono></span> },
              { key: "verdict", label: tr("Veredito"), render: (r) => verdictSelect("ua", r.value || "") },
              { key: "n", label: tr("Eventos"), num: true },
              { key: "ips", label: tr("IPs"), num: true },
            ]} />
          </Section>
          <IncidentExtras incidentId={inc.id} zoneId={inc.zone_id} ips={inc.ips} />
          <IncidentChat incidentId={inc.id} />
        </>
      )}

      {tab === "activity" && (
        <Section title={tr("Atividades e comentários")}>
          <form className="mb-4 flex items-end gap-2" onSubmit={async (e) => {
            e.preventDefault();
            if (!comment.trim()) return;
            await save({ comment: comment.trim() }, tr("Comentário adicionado"));
            setComment("");
          }}>
            <div className="flex-1"><Input size="sm" className="w-full" aria-label={tr("Comentário")} placeholder={tr("Adicionar comentário…")} value={comment} disabled={!analyst} onChange={(e) => setComment(e.target.value)} /></div>
            <Button type="submit" size="sm" variant="primary" icon={<ChatCircleTextIcon />} disabled={!analyst}>{tr("Comentar")}</Button>
          </form>
          <ol className="flex flex-col gap-3">
            {data.activity.map((a) => (
              <li key={a.id} className="border-l-2 border-kumo-hairline pl-3">
                <div className="flex flex-wrap items-center gap-2 text-xs text-kumo-subtle">
                  <span>{fmtDt(a.at)}</span><span>·</span><span>{a.actor}</span>
                  <Badge variant={a.type === "comment" ? "blue" : a.type === "created" ? "neutral" : "outline"}>{a.type}</Badge>
                </div>
                <div className="mt-0.5 whitespace-pre-wrap text-sm">{a.text}</div>
              </li>
            ))}
          </ol>
        </Section>
      )}

      {tab === "similar" && (
        <Section title={tr("Incidentes semelhantes (30 dias)")} description={tr("Mesmo ASN, mesma ferramenta ou mesma técnica MITRE.")} flush>
          <DataTable rows={data.similar} empty={tr("Nenhum incidente semelhante.")} onRow={(r) => onOpen(r.id)} cols={[
            { key: "severity", label: tr("Severidade"), render: (r) => <SeverityBadge s={r.severity} /> },
            { key: "title", label: tr("Incidente"), className: "max-w-[28rem] whitespace-normal", render: (r) => <span>#{r.id} · {r.title}</span> },
            { key: "reason", label: tr("Por quê"), render: (r) => <Badge variant="outline">{r.reason}</Badge> },
            { key: "status", label: tr("Status"), render: (r) => STATUS_PT[r.status] },
            { key: "events", label: tr("Eventos"), num: true },
            { key: "last_seen", label: tr("Última atividade"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.last_seen)}</span> },
          ]} />
        </Section>
      )}

      <div className="flex items-center gap-2 text-kumo-subtle">
        <InfoIcon /><Text variant="secondary" size="xs">{tr("Status, responsável, classificação, vereditos e comentários ficam no D1 e aparecem no histórico de atividades com o e-mail do Access.")}</Text>
      </div>
    </div>
  );
}

function AlertsTable({ alerts, onFilter }: { alerts: Detail["alerts"]; onFilter: (f: Filters, hours?: number) => void }) {
  if (!alerts.length) return <div className="p-4"><Banner variant="secondary" icon={<ShieldWarningIcon weight="fill" />} title={tr("Sem alertas")} description={tr("Nenhum evento no intervalo do incidente.")} /></div>;
  return (
    <DataTable rows={alerts} onRow={(r) => onFilter({ rule: r.rule_id }, 168)} cols={[
      { key: "first", label: tr("Início"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.first)}</span> },
      { key: "title", label: tr("Alerta (regra)"), className: "max-w-80 whitespace-normal", render: (r) => <div><div>{r.title}</div><Mono className="text-kumo-subtle">{r.rule_id}</Mono></div> },
      { key: "source", label: tr("Produto") },
      { key: "actions", label: tr("Ações"), render: (r) => <div className="flex flex-wrap gap-1">{String(r.actions || "").split(",").map((a) => <ActionBadge key={a} action={a} />)}</div> },
      { key: "mitre", label: tr("MITRE"), render: (r) => <div className="flex flex-wrap gap-1">{[...new Set(String(r.mitre || "").split(",").filter(Boolean))].map((t) => <Badge key={t} variant="outline">{t}</Badge>)}</div> },
      { key: "events", label: tr("Eventos"), num: true, render: (r) => fmtN(r.events) },
      { key: "exposed", label: tr("Origem 2xx"), num: true, render: (r) => <Heat n={r.exposed} max={1} /> },
    ]} />
  );
}
