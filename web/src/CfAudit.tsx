// Log de auditoria da conta Cloudflare.

import { Badge } from "@cloudflare/kumo";
import { api, fmtDt } from "./lib";
import { DataTable, ErrorBanner, Loading, Mono, Section, useApi } from "./ui";

interface Entry { id: string; when: string; actor: string; ip: string | null; action: string; resource: string; zone: string | null; result: string | null; sensitive: boolean }

export function CfAudit() {
  const { data, error, loading } = useApi(() => api<{ account: string; entries: Entry[] }>("/api/cf-audit?days=3"), []);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  return (
    <Section title="Auditoria da conta Cloudflare (3 dias)" flush
      description="Quem mudou o quê na conta, inclusive fora do painel. Ações de token, membros, MFA e cobrança geram alerta.">
      <DataTable<Entry> rows={data?.entries ?? []} search empty="Nenhum registro no período." cols={[
        { key: "when", label: "Quando", render: (r) => <span className="whitespace-nowrap">{fmtDt(r.when)}</span> },
        { key: "actor", label: "Quem" },
        { key: "ip", label: "IP", render: (r) => r.ip ? <Mono>{r.ip}</Mono> : "—" },
        { key: "action", label: "Ação", render: (r) => r.sensitive ? <Badge variant="orange">{r.action}</Badge> : r.action },
        { key: "resource", label: "Recurso" },
        { key: "zone", label: "Zona", render: (r) => r.zone ?? "—" },
      ]} />
    </Section>
  );
}
