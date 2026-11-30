// Atividade dos usuários do painel: quem entrou, o que abriu, consultou, exportou e alterou.

import { useState } from "react";
import { Badge, Banner, Button, Select, Text } from "@cloudflare/kumo";
import { api, fmtDt, fmtN } from "./lib";
import { DataTable, ErrorBanner, Loading, Mono, Section, useApi } from "./ui";
import { tr } from "./i18n";

interface U { email: string; role: string | null; last_seen: string; first_seen: string; sessions: number; views: number; queries: number; exports: number; changes: number; denied: number; country: string | null }
interface Row { id: number; at: string; email: string; role: string | null; kind: string; action: string; target: string | null; zone_name: string | null; status: number | null; ip: string | null; country: string | null }

const KIND_PT: Record<string, string> = { sessao: tr("Acesso"), tela: tr("Tela"), consulta: tr("Consulta"), exportacao: tr("Exportação"), alteracao: tr("Alteração"), negado: tr("Negado") };
const KIND_VARIANT: Record<string, React.ComponentProps<typeof Badge>["variant"]> = { sessao: "info", tela: "neutral", consulta: "blue", exportacao: "orange", alteracao: "warning", negado: "red" };

export function Activity({ canView }: { canView: boolean }) {
  const [days, setDays] = useState("7");
  const [user, setUser] = useState("");
  const [kind, setKind] = useState("");
  const q = `days=${days}${user ? `&user=${encodeURIComponent(user)}` : ""}${kind ? `&kind=${kind}` : ""}`;
  const users = useApi(() => (canView ? api<{ items: U[] }>(`/api/activity/users?days=${days}`) : Promise.resolve({ items: [] as U[] })), [days, canView]);
  const rows = useApi(() => (canView ? api<{ items: Row[] }>(`/api/activity?${q}`) : Promise.resolve({ items: [] as Row[] })), [q, canView]);
  if (!canView) return <Banner variant="alert" title={tr("Sem acesso")} description={tr("O registro de atividade cobre todos os usuários: só analistas com acesso a todas as zonas o veem.")} />;

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Select aria-label={tr("Período")} size="sm" className="w-36" value={days} onValueChange={(v) => setDays(String(v))} items={{ "1": tr("24 horas"), "7": tr("7 dias"), "30": tr("30 dias"), "90": tr("90 dias") }} />
        <Select aria-label={tr("Tipo")} size="sm" className="w-44" value={kind || "all"} onValueChange={(v) => setKind(v === "all" ? "" : String(v))} items={{ all: tr("Todos os tipos"), ...KIND_PT }} />
        {user && <Button size="sm" variant="secondary" onClick={() => setUser("")}>{tr("Usuário: {0} ✕", [user])}</Button>}
        <div className="flex-1" />
        <Button size="sm" variant="secondary" onClick={() => { window.location.href = `/api/activity.csv?${q}`; }}>{tr("Exportar CSV")}</Button>
      </div>
      <Section title={tr("Usuários")} description={tr("Clique em um usuário para ver só as ações dele. Usuários aprovados no Access que nunca abriram o painel não aparecem.")} flush>
        {users.loading && !users.data ? <Loading /> : users.error ? <ErrorBanner message={users.error} /> : (
          <DataTable<U> rows={users.data!.items} onRow={(r) => setUser(r.email)} empty={tr("Nenhuma atividade no período.")} cols={[
            { key: "email", label: tr("Usuário") },
            { key: "role", label: tr("Papel"), render: (r) => <Badge variant={r.role === "analyst" ? "orange" : "neutral"}>{r.role === "analyst" ? tr("analista") : tr("leitor")}</Badge> },
            { key: "last_seen", label: tr("Último acesso"), render: (r) => fmtDt(r.last_seen) },
            { key: "country", label: tr("País") },
            { key: "sessions", label: tr("Acessos"), num: true, render: (r) => fmtN(r.sessions) },
            { key: "views", label: tr("Telas"), num: true, render: (r) => fmtN(r.views) },
            { key: "queries", label: tr("Consultas"), num: true, render: (r) => fmtN(r.queries) },
            { key: "exports", label: tr("Exportações"), num: true, render: (r) => fmtN(r.exports) },
            { key: "changes", label: tr("Alterações"), num: true, render: (r) => fmtN(r.changes) },
            { key: "denied", label: tr("Negados"), num: true, render: (r) => (r.denied ? <Badge variant="red">{r.denied}</Badge> : "0") },
          ]} />
        )}
      </Section>
      <Section title={tr("Linha do tempo das ações")} description={tr("Até 500 registros. Corpo das requisições não é guardado; telas e consultas repetidas em 10 min viram uma linha.")} flush>
        {rows.loading && !rows.data ? <Loading /> : rows.error ? <ErrorBanner message={rows.error} /> : (
          <DataTable<Row> rows={rows.data!.items} search empty={tr("Nenhuma ação no período.")} cols={[
            { key: "at", label: tr("Quando"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.at)}</span> },
            { key: "email", label: tr("Usuário") },
            { key: "kind", label: tr("Tipo"), render: (r) => <Badge variant={KIND_VARIANT[r.kind] || "neutral"}>{KIND_PT[r.kind] || r.kind}</Badge> },
            { key: "action", label: tr("Ação"), render: (r) => <Mono>{r.action}</Mono> },
            { key: "target", label: tr("Alvo"), render: (r) => (r.target ? <Mono>{r.target}</Mono> : "—") },
            { key: "zone_name", label: tr("Zona"), render: (r) => r.zone_name || "—" },
            { key: "ip", label: "IP", render: (r) => (r.ip ? <Mono>{r.ip}{r.country ? ` (${r.country})` : ""}</Mono> : "—") },
            { key: "status", label: "HTTP" },
          ]} />
        )}
      </Section>
      <Text size="xs" variant="secondary">{tr("Retenção: 180 dias (ACTIVITY_RETENTION_DAYS).")}</Text>
    </div>
  );
}
