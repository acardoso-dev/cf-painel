// Relatórios semanal e mensal em PDF: geração sob demanda, prévia do resumo e agendamento por e-mail.

import { useEffect, useState } from "react";
import { Badge, Banner, Button, Input, LayerCard, Select, Switch, Text, useKumoToastManager } from "@cloudflare/kumo";
import { DownloadSimpleIcon, EyeIcon, InfoIcon, TrashIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, getMe, markFresh } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Section, useAnalyst, useApi } from "./ui";
import { getLang, tr } from "./i18n";

interface Delta { cur: number; prev: number; pct: number | null }
interface Finding { id: string; title: string; priority: string; impact: string; events: number; owners: string[]; waf?: string; app?: string }
interface Preview {
  meta: { title: string; scope: string; periodLabel: string; prevLabel: string };
  exec: {
    totals: { events: Delta; mitigated: Delta; monitored: Delta; escaped: Delta; reached: Delta; ips: Delta };
    efficacy: { pct: number | null; prevPct: number | null };
    incidents: { total: number; open: number; critical: number; exposed: number };
    risks: Finding[];
  };
  tech: { unmitigated: { total: number; reached: number; reasons: { id: string; label: string; events: number; share: number }[] } };
}
interface Cfg {
  weekly: boolean; monthly: boolean; to: string[]; effectiveTo: string[]; from: string; bindingPresent: boolean; lang: "pt" | "en";
  utcOffsetHours: number; hourLocal: number;
  log: { at: string; title: string; channels: string | null; result: string }[];
}

const PRIO: Record<string, React.ComponentProps<typeof Badge>["variant"]> = { P1: "red", P2: "orange", P3: "blue", P4: "neutral" as React.ComponentProps<typeof Badge>["variant"] };

const fmtPct = (d: Delta) => (d.pct === null ? tr("novo") : `${d.pct > 0 ? "+" : ""}${d.pct.toLocaleString(getLang() === "en" ? "en-US" : "pt-BR")}%`);

async function downloadFile(path: string, fallbackName = "relatorio-waf.pdf") {
  const res = await fetch(path, { credentials: "same-origin", headers: { "X-Requested-With": "panel", "X-Lang": getLang() } });
  if (!res.ok) {
    const j = await res.json().catch(() => ({})) as { error?: string };
    throw new Error(j.error || `HTTP ${res.status}`);
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get("Content-Disposition") || "")?.[1] || fallbackName;
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

function Generate({ zoneId, zoneName, onGenerated }: { zoneId: string; zoneName: string; onGenerated: () => void }) {
  const toast = useKumoToastManager();
  const [kind, setKind] = useState<"weekly" | "monthly">("weekly");
  const [mode, setMode] = useState<"closed" | "rolling">("closed");
  const [scope, setScope] = useState<"zone" | "all">("zone");
  const [busy, setBusy] = useState("");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [error, setError] = useState("");
  const query = `kind=${kind}&mode=${mode}&zone=${scope === "all" ? "all" : zoneId}`;
  useEffect(() => { setPreview(null); setError(""); }, [kind, mode, scope, zoneId]);

  const run = async (what: "pdf" | "preview") => {
    setBusy(what); setError("");
    try {
      if (what === "pdf") { await downloadFile(`/api/reports/pdf?${query}`); onGenerated(); toast.add({ title: tr("Relatório gerado"), description: tr("O PDF foi baixado."), variant: "success" }); }
      else setPreview(await api<Preview>(`/api/reports/preview?${query}`));
    } catch (e) { setError((e as Error).message); } finally { setBusy(""); }
  };

  return (
    <div className="flex flex-col gap-4">
      <LayerCard>
        <LayerCard.Secondary>{tr("Gerar relatório")}</LayerCard.Secondary>
        <LayerCard.Primary className="flex flex-col gap-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <Select label={tr("Tipo")} value={kind} items={{ weekly: tr("Semanal"), monthly: tr("Mensal") }} onValueChange={(v) => setKind(v === "monthly" ? "monthly" : "weekly")} />
            <Select label={tr("Período")} value={mode} onValueChange={(v) => setMode(v === "rolling" ? "rolling" : "closed")}
              items={{
                closed: kind === "weekly" ? tr("Última semana fechada (segunda a domingo)") : tr("Último mês fechado"),
                rolling: kind === "weekly" ? tr("Últimos 7 dias, até agora") : tr("Últimos 30 dias, até agora"),
              }} />
            <Select label={tr("Escopo")} value={scope} onValueChange={(v) => setScope(v === "all" ? "all" : "zone")}
              items={{ zone: zoneName, all: tr("Todas as zonas que vejo") }} />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="primary" icon={<DownloadSimpleIcon />} loading={busy === "pdf"} disabled={!!busy} onClick={() => run("pdf")}>{tr("Baixar PDF")}</Button>
            <Button icon={<EyeIcon />} loading={busy === "preview"} disabled={!!busy} onClick={() => run("preview")}>{tr("Pré-visualizar resumo")}</Button>
            <Text variant="secondary" size="xs">{tr("O PDF tem duas partes: Resumo Executivo e Assuntos Técnicos. Um relatório a cada 30 segundos por usuário.")}</Text>
          </div>
          {error && <ErrorBanner message={error} />}
        </LayerCard.Primary>
      </LayerCard>

      {busy === "preview" && !preview && <Loading />}
      {preview && <PreviewView p={preview} />}
    </div>
  );
}

interface RFile {
  id: string; kind: "weekly" | "monthly"; zone_id: string; zone: string | null; filename: string; size_bytes: number;
  period_from: string | null; period_to: string | null; created_at: string; created_by: string;
  artifacts: { id: string; filename: string; size_bytes: number }[];
}
const fmtSize = (n: number) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.max(1, Math.round(n / 1024))} KB`);
const csvLabel = (name: string) => (name.endsWith("-evidencias.csv") ? tr("Evidências (CSV)") : name.endsWith("-priorizacao.csv") ? tr("Priorização (CSV)") : "CSV");

function Files({ reload }: { reload: number }) {
  const analyst = useAnalyst();
  const toast = useKumoToastManager();
  const [n, setN] = useState(0);
  const { data, error, loading } = useApi(() => api<{ storage: boolean; files: RFile[] }>("/api/reports/files"), [reload, n]);
  const [busy, setBusy] = useState("");
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  if (!data.storage) return (
    <Banner icon={<InfoIcon />} variant="alert" description={tr("Para guardar e listar os relatórios gerados, configure o armazenamento R2 (binding REPORTS no wrangler.toml). Enquanto isso, o PDF é gerado e baixado na hora.")} />
  );
  const get = async (id: string, path: string, name: string) => {
    setBusy(id);
    try { await downloadFile(path, name); } catch (e) { toast.add({ title: tr("Não foi possível baixar"), description: (e as Error).message, variant: "error" }); } finally { setBusy(""); }
  };
  const del = async (f: RFile) => {
    setBusy(f.id);
    try { await api(`/api/reports/${f.id}`, { method: "DELETE" }); markFresh(); setN((x) => x + 1); toast.add({ title: tr("Relatório removido"), variant: "success" }); }
    catch (e) { toast.add({ title: tr("Não foi possível remover"), description: (e as Error).message, variant: "error" }); } finally { setBusy(""); }
  };
  return (
    <Section title={tr("Relatórios gerados")} description={tr("Guardados no R2 privado. O download passa pelo painel, com checagem de acesso e de zona.")} flush>
      <DataTable<RFile> rows={data.files} empty={tr("Nenhum relatório guardado ainda.")} cols={[
        { key: "created_at", label: tr("Gerado em"), render: (r) => fmtDt(r.created_at) },
        { key: "kind", label: tr("Tipo"), render: (r) => (r.kind === "weekly" ? tr("Semanal") : tr("Mensal")) },
        { key: "zone", label: tr("Escopo"), render: (r) => r.zone ?? tr("Todas as zonas") },
        { key: "period", label: tr("Período"), render: (r) => `${(r.period_from || "").slice(0, 10)} → ${(r.period_to || "").slice(0, 10)}` },
        { key: "size", label: tr("Tamanho"), render: (r) => fmtSize(r.size_bytes) },
        { key: "by", label: tr("Por"), render: (r) => r.created_by },
        { key: "act", label: "", render: (r) => (
          <div className="flex flex-wrap items-center gap-1">
            <Button size="sm" icon={<DownloadSimpleIcon />} loading={busy === r.id} disabled={!!busy} onClick={() => get(r.id, `/api/reports/${r.id}/download`, r.filename)}>PDF</Button>
            {r.artifacts.map((a) => <Button key={a.id} size="sm" variant="secondary" disabled={!!busy} onClick={() => get(a.id, `/api/artifacts/${a.id}/download`, a.filename)}>{csvLabel(a.filename)}</Button>)}
            {analyst && <Button size="sm" variant="secondary-destructive" icon={<TrashIcon />} aria-label={tr("Remover")} disabled={!!busy} onClick={() => del(r)} />}
          </div>
        ) },
      ]} />
    </Section>
  );
}

function PreviewView({ p }: { p: Preview }) {
  const t = p.exec.totals;
  const eff = p.exec.efficacy.pct;
  const tone = eff === null ? "" : eff >= 95 ? "text-kumo-success" : eff >= 85 ? "text-kumo-warning" : "text-kumo-danger";
  return (
    <Section title={p.meta.title} description={`${p.meta.scope} · ${p.meta.periodLabel}`}>
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Kpi label={tr("Eventos analisados")} value={fmtN(t.events.cur)} sub={fmtPct(t.events)} />
        <Kpi label={tr("Mitigados pelo WAF")} value={fmtN(t.mitigated.cur)} sub={fmtPct(t.mitigated)} />
        <Kpi label={tr("Suspeitos sem bloqueio")} value={fmtN(t.escaped.cur)} sub={`${fmtPct(t.escaped)} · ${fmtN(t.reached.cur)} ${tr("chegaram à aplicação")}`} />
        <Kpi label={tr("Eficácia da proteção")} value={<span className={tone}>{eff === null ? "—" : `${eff.toLocaleString(getLang() === "en" ? "en-US" : "pt-BR")}%`}</span>}
          sub={p.exec.efficacy.prevPct === null ? undefined : `${tr("anterior")}: ${p.exec.efficacy.prevPct}%`} />
      </div>
      <Text variant="secondary" size="sm">
        {tr("Incidentes no período: {0} ({1} em aberto, {2} críticos).", [p.exec.incidents.total, p.exec.incidents.open, p.exec.incidents.critical])}
      </Text>
      <DataTable<Finding> rows={p.exec.risks} empty={tr("Nenhum risco aberto relevante no período.")} cols={[
        { key: "priority", label: tr("Prior."), render: (r) => <Badge variant={PRIO[r.priority]}>{r.priority}</Badge> },
        { key: "title", label: tr("Principais riscos abertos"), render: (r) => <div><Text bold>{r.title}</Text><div><Text variant="secondary" size="xs">{r.impact}</Text></div></div> },
        { key: "events", label: tr("Eventos"), render: (r) => (r.events ? fmtN(r.events) : "—") },
        { key: "owners", label: tr("Responsável"), render: (r) => r.owners.join(", ") },
      ]} />
      {p.tech.unmitigated.reasons.length > 0 && (
        <Text variant="secondary" size="xs">
          {tr("Não mitigados:")} {p.tech.unmitigated.reasons.map((r) => `${r.label} (${fmtN(r.events)})`).join(" · ")}
        </Text>
      )}
    </Section>
  );
}

function Schedule() {
  const toast = useKumoToastManager();
  const analyst = useAnalyst();
  const canEdit = analyst && getMe()?.scope === "all";
  const [reload, setReload] = useState(0);
  const { data, error, loading } = useApi(() => api<Cfg>("/api/reports/config"), [reload]);
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data) setTo(data.to.join(", ")); }, [data]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const save = async (body: Record<string, unknown>, ok: string) => {
    setBusy(true);
    try {
      await api("/api/reports/config", { method: "PUT", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });
      markFresh(); setReload((n) => n + 1);
      toast.add({ title: ok, variant: "success" });
    } catch (e) { toast.add({ title: tr("Não foi possível salvar"), description: (e as Error).message, variant: "error" }); } finally { setBusy(false); }
  };
  const hh = `${String(data.hourLocal).padStart(2, "0")}:00 (UTC${data.utcOffsetHours >= 0 ? "+" : "-"}${Math.abs(data.utcOffsetHours)})`;
  const ready = data.bindingPresent && !!data.from && data.effectiveTo.length > 0;

  return (
    <LayerCard>
      <LayerCard.Secondary>{tr("Envio automático por e-mail")}</LayerCard.Secondary>
      <LayerCard.Primary className="flex flex-col gap-3">
        {!data.bindingPresent && <Banner icon={<InfoIcon />} variant="alert" description={tr("O binding EMAIL não está configurado no wrangler.toml; o envio automático fica indisponível.")} />}
        {data.bindingPresent && !data.from && <Banner icon={<InfoIcon />} variant="alert" description={tr("Defina o remetente na aba Alertas das configurações do painel.")} />}
        <div className="flex items-center justify-between gap-3">
          <div><Text bold>{tr("Relatório semanal")}</Text><div><Text variant="secondary" size="xs">{tr("Toda segunda-feira, a partir das {0}. Cobre a semana anterior (segunda a domingo).", [hh])}</Text></div></div>
          <Switch size="sm" aria-label={tr("Relatório semanal")} checked={data.weekly} disabled={!canEdit || busy} onCheckedChange={(on) => save({ weekly: on }, on ? tr("Semanal ligado") : tr("Semanal desligado"))} />
        </div>
        <div className="flex items-center justify-between gap-3">
          <div><Text bold>{tr("Relatório mensal")}</Text><div><Text variant="secondary" size="xs">{tr("No 1º dia útil do mês, a partir das {0}. Cobre o mês anterior inteiro.", [hh])}</Text></div></div>
          <Switch size="sm" aria-label={tr("Relatório mensal")} checked={data.monthly} disabled={!canEdit || busy} onCheckedChange={(on) => save({ monthly: on }, on ? tr("Mensal ligado") : tr("Mensal desligado"))} />
        </div>
        <div className="max-w-xl">
          <Input label={tr("Destinatários dos relatórios (até 10, separados por vírgula)")} value={to} disabled={!canEdit} placeholder={data.effectiveTo.join(", ") || tr("soc@exemplo.com")}
            onChange={(e) => setTo(e.target.value)} onBlur={() => to !== data.to.join(", ") && save({ to }, tr("Destinatários salvos"))} />
          <Text variant="secondary" size="xs">
            {data.to.length ? tr("Remetente: {0}.", [data.from || "—"]) : tr("Vazio = os mesmos destinatários dos alertas ({0}). Remetente: {1}.", [data.effectiveTo.join(", ") || "—", data.from || "—"])}
          </Text>
        </div>
        <Text variant="secondary" size="xs">
          {ready ? tr("Agendamento pronto. O idioma do PDF segue o idioma dos alertas e o relatório cobre todas as zonas.") : tr("Configure e-mail de remetente, destinatários e o binding EMAIL para ativar o envio.")}
        </Text>
        {data.log.length > 0 && (
          <DataTable<Cfg["log"][number]> rows={data.log} cols={[
            { key: "at", label: tr("Quando"), render: (r) => fmtDt(r.at) },
            { key: "title", label: tr("Relatório"), render: (r) => r.title },
            { key: "result", label: tr("Resultado"), render: (r) => <Badge variant={r.result === "ok" ? "green" : "red"}>{r.result === "ok" ? tr("enviado") : r.result}</Badge> },
          ]} />
        )}
      </LayerCard.Primary>
    </LayerCard>
  );
}

export function Reports({ zoneId, zoneName }: { zoneId: string; zoneName: string }) {
  const [reload, setReload] = useState(0);
  return (
    <div className="flex flex-col gap-5">
      <Generate zoneId={zoneId} zoneName={zoneName} onGenerated={() => setReload((n) => n + 1)} />
      <Files reload={reload} />
      <Schedule />
    </div>
  );
}
