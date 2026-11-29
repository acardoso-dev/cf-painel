// Postura de segurança: checklist com nota, exposição da origem / subdomínios e mudanças de configuração.

import { useState } from "react";
import { Badge, Banner, Button, Tabs, Text, useKumoToastManager } from "@cloudflare/kumo";
import { api, fmtDt, markFresh } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useAnalyst, useApi } from "./ui";
import { tr } from "./i18n";

type Variant = React.ComponentProps<typeof Badge>["variant"];
const STATUS: Record<string, [string, Variant]> = { ok: ["OK", "green"], warn: [tr("Atenção"), "orange"], fail: ["Falha", "red"], info: ["Info", "blue"] };
const SEV: Record<string, Variant> = { alta: "red", "média": "orange", baixa: "blue", info: "neutral" as Variant };
const GROUP_PT: Record<string, string> = { tls: "TLS", waf: "WAF", dns: "DNS", email: tr("E-mail"), acesso: tr("Origem") };
const SECTION_PT: Record<string, string> = { dns: "DNS", rules: tr("Regras"), iar: tr("Regras de IP"), settings: tr("Configuração") };
const KIND_PT: Record<string, string> = { added: tr("Criado"), removed: tr("Removido"), changed: tr("Alterado") };

interface Check { id: string; group: string; title: string; status: string; weight: number; detail: string; fix?: string }
interface Posture { score: number; grade: string; counts: Record<string, number>; checks: Check[] }
interface Finding { key: string; sev: string; title: string; detail: string; host?: string; fix?: string }
interface Exposure { findings: Finding[]; live: { last_run: string | null }; ct: { last_run: string | null; complete: boolean; error: string | null; names: { name: string; first_seen: string; issuer: string | null; has_dns: number }[] } }
interface Change { at: string; section: string; kind: string; item: string; before: string | null; after: string | null; via: string }

function Checklist({ zoneId }: { zoneId: string }) {
  const { data, error, loading } = useApi(() => api<Posture>(`/api/zones/${zoneId}/posture`), [zoneId]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  const tone = data.score >= 80 ? "text-kumo-success" : data.score >= 50 ? "text-kumo-warning" : "text-kumo-danger";
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Kpi label={tr("Nota")} value={<span className={tone}>{data.score}</span>} sub={`Conceito ${data.grade}`} />
        <Kpi label={tr("Falhas")} value={data.counts.fail} />
        <Kpi label={tr("Atenção")} value={data.counts.warn} />
        <Kpi label={tr("OK")} value={data.counts.ok} />
      </div>
      <Section title={tr("Checklist")} flush description={tr("Calculado com a configuração já sincronizada. Itens em falha pesam mais na nota.")}>
        <DataTable<Check> rows={data.checks} cols={[
          { key: "status", label: tr("Status"), render: (r) => <Badge variant={STATUS[r.status]?.[1]}>{STATUS[r.status]?.[0] ?? r.status}</Badge> },
          { key: "group", label: tr("Área"), render: (r) => GROUP_PT[r.group] ?? r.group },
          { key: "title", label: tr("Verificação"), render: (r) => <div><Text bold>{r.title}</Text><div><Text variant="secondary" size="xs">{r.detail}</Text></div></div> },
          { key: "fix", label: tr("Como corrigir"), render: (r) => r.fix ? <Text variant="secondary" size="sm">{r.fix}</Text> : "—" },
        ]} />
      </Section>
    </div>
  );
}

function Exposicao({ zoneId }: { zoneId: string }) {
  const analyst = useAnalyst();
  const toast = useKumoToastManager();
  const [n, setN] = useState(0);
  const [busy, setBusy] = useState(false);
  const { data, error, loading } = useApi(() => api<Exposure>(`/api/zones/${zoneId}/exposure`), [zoneId, n]);
  const scan = async () => {
    setBusy(true);
    try { await api(`/api/zones/${zoneId}/exposure`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); markFresh(); setN((x) => x + 1); toast.add({ title: tr("Varredura concluída") }); }
    catch (e) { toast.add({ title: tr("Não foi possível varrer"), description: (e as Error).message, variant: "error" }); }
    finally { setBusy(false); }
  };
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;
  const newNoDns = data.ct.names.filter((x) => !x.has_dns);
  return (
    <div className="flex flex-col gap-4">
      <Section title={tr("Achados de exposição")} flush
        description={data.live.last_run ? tr("Checagem de CNAME órfão: {0}. A varredura roda sozinha 1x por dia.", [fmtDt(data.live.last_run)]) : tr("Checagem de CNAME órfão e de certificados ainda não rodou. Os achados abaixo vêm só do DNS sincronizado.")}
        right={analyst ? <Button size="xs" loading={busy} onClick={scan}>{tr("Varrer agora")}</Button> : undefined}>
        <DataTable<Finding> rows={data.findings} empty={tr("Nenhum achado.")} cols={[
          { key: "sev", label: tr("Severidade"), render: (r) => <Badge variant={SEV[r.sev]}>{r.sev}</Badge> },
          { key: "title", label: tr("Achado"), render: (r) => <div><Text bold>{r.title}</Text><div><Text variant="secondary" size="xs">{r.detail}</Text></div></div> },
          { key: "fix", label: tr("Como corrigir"), render: (r) => r.fix ? <Text variant="secondary" size="sm">{r.fix}</Text> : "—" },
        ]} />
      </Section>
      <Section title={tr("Certificate Transparency")} flush
        description={tr("Nomes que receberam certificado público. Os que não existem no DNS merecem atenção: subdomínio esquecido ou emissão indevida.")}>
        {data.ct.error && <div className="p-3"><Banner variant="alert" title={tr("Consulta ao Cert Spotter")} description={data.ct.error} /></div>}
        {!data.ct.complete && !data.ct.error && <div className="px-4 pt-3"><Text variant="secondary" size="sm">{tr("Lendo o histórico pela primeira vez. Nada gera alerta até terminar.")}</Text></div>}
        <DataTable rows={data.ct.names} search empty={tr("Nenhum nome visto ainda.")} cols={[
          { key: "name", label: tr("Nome"), render: (r: any) => <Mono>{r.name}</Mono> },
          { key: "has_dns", label: tr("DNS"), render: (r: any) => r.has_dns ? <Badge variant="green">{tr("existe")}</Badge> : <Badge variant="orange">{tr("sem registro")}</Badge> },
          { key: "issuer", label: tr("Emissor"), render: (r: any) => r.issuer ?? "—" },
          { key: "first_seen", label: tr("Visto em"), render: (r: any) => fmtDt(r.first_seen) },
        ]} />
        {newNoDns.length === 0 ? null : <div className="px-4 pb-3"><Text variant="secondary" size="xs">{newNoDns.length} {tr("nome(s) sem registro DNS.")}</Text></div>}
      </Section>
    </div>
  );
}

function Mudancas({ zoneId }: { zoneId: string }) {
  const { data, error, loading } = useApi(() => api<{ days: number; changes: Change[] }>(`/api/zones/${zoneId}/changes?days=30`), [zoneId]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  return (
    <Section title={tr("Mudanças de configuração (30 dias)")} flush
      description={tr("Comparação entre sincronizações. 'Externo' = alterado direto na Cloudflare, sem passar pelo painel.")}>
      <DataTable<Change> rows={data?.changes ?? []} search empty={tr("Nenhuma mudança detectada.")} cols={[
        { key: "at", label: tr("Quando"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.at)}</span> },
        { key: "via", label: tr("Origem"), render: (r) => <Badge variant={r.via === "externo" ? "orange" : "neutral" as Variant}>{r.via}</Badge> },
        { key: "section", label: tr("Área"), render: (r) => SECTION_PT[r.section] ?? r.section },
        { key: "kind", label: tr("Tipo"), render: (r) => KIND_PT[r.kind] ?? r.kind },
        { key: "item", label: tr("Item"), render: (r) => <div><Mono>{r.item}</Mono>{r.before || r.after ? <div><Text variant="secondary" size="xs">{[r.before && `antes: ${r.before}`, r.after && `depois: ${r.after}`].filter(Boolean).join("  →  ")}</Text></div> : null}</div> },
      ]} />
    </Section>
  );
}

export function Posture({ zoneId }: { zoneId: string }) {
  const [tab, setTab] = useState("check");
  return (
    <div className="flex flex-col gap-4">
      <Tabs variant="underline" value={tab} onValueChange={(v) => setTab(String(v))} tabs={[
        { value: "check", label: tr("Checklist") }, { value: "expo", label: tr("Exposição") }, { value: "mud", label: tr("Mudanças") },
      ]} />
      {tab === "check" && <Checklist zoneId={zoneId} />}
      {tab === "expo" && <Exposicao zoneId={zoneId} />}
      {tab === "mud" && <Mudancas zoneId={zoneId} />}
    </div>
  );
}
