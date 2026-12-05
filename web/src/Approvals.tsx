// Aba "Aprovações": ações de alto risco pedidas por um analista esperam aqui a decisão de outro analista.
//
// [INPUT]: GET /api/approvals e POST /api/approvals/:id/(approve|reject) (src/approvals.ts); useWrite de write.tsx
// [OUTPUT]: componente Approvals
// [POS]: aba de PanelSettings; só lista e decide, a execução acontece no servidor.
// [PROTOCOL]: Update this header on change, then check CLAUDE.md

import { useState } from "react";
import { Badge, Button, LayerCard, Text } from "@cloudflare/kumo";
import { api, fmtDt } from "./lib";
import { DataTable, ErrorBanner, Loading, Mono, useApi } from "./ui";
import { useWrite } from "./write";
import { tr } from "./i18n";

interface Row {
  id: number; zone_name: string | null; summary: string; payload: string; status: string;
  requested_by: string; requested_at: string; decided_by: string | null; decided_at: string | null;
}

const STATUS_PT: Record<string, string> = {
  pending: tr("Aguardando"), approved: tr("Aprovado"), rejected: tr("Rejeitado"), expired: tr("Expirado"), failed: tr("Falhou ao aplicar"),
};

export function Approvals() {
  const [n, setN] = useState(0);
  const { data, error, loading } = useApi(() => api<{ items: Row[]; ttlHours: number; me: string }>("/api/approvals"), [n]);
  const write = useWrite();
  const [busy, setBusy] = useState<number | null>(null);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  const me = (data?.me || "").toLowerCase();

  const decide = async (id: number, what: "approve" | "reject") => {
    setBusy(id);
    try { await write(`/api/approvals/${id}/${what}`, "POST"); } catch (e) { alert((e as Error).message); }
    setBusy(null); setN((x) => x + 1);
  };

  return (
    <div className="flex flex-col gap-3">
      <Text variant="secondary" size="sm">
        {tr("Liberar IP, regra \"ignorar\", trocar destino de DNS e enfraquecer SSL/TLS precisam da aprovação de outro analista. Pedidos expiram em {0} h. Quem pediu só pode cancelar.", [data?.ttlHours ?? 24])}
      </Text>
      <LayerCard className="overflow-hidden p-0">
        <DataTable<Row> rows={data?.items || []} empty={tr("Nenhum pedido nos últimos 30 dias.")} cols={[
          { key: "requested_at", label: tr("Pedido em"), render: (r) => <span className="whitespace-nowrap">{fmtDt(r.requested_at)}</span> },
          { key: "requested_by", label: tr("Quem pediu") },
          { key: "zone_name", label: tr("Zona"), render: (r) => r.zone_name || "—" },
          { key: "summary", label: tr("Ação"), render: (r) => <Mono>{r.summary}</Mono> },
          { key: "payload", label: tr("Detalhe"), render: (r) => <span className="line-clamp-2 max-w-72 font-mono text-xs">{r.payload}</span> },
          { key: "status", label: tr("Situação"), render: (r) => (
            <span>{r.status === "pending" ? <Badge variant="blue">{STATUS_PT.pending}</Badge> : STATUS_PT[r.status] || r.status}{r.decided_by ? ` · ${r.decided_by}` : ""}</span>) },
          { key: "id", label: "", render: (r) => r.status !== "pending" ? null : (
            <span className="flex gap-2">
              {r.requested_by.toLowerCase() !== me && <Button size="sm" variant="primary" disabled={busy === r.id} onClick={() => decide(r.id, "approve")}>{tr("Aprovar")}</Button>}
              <Button size="sm" variant="secondary" disabled={busy === r.id} onClick={() => decide(r.id, "reject")}>{r.requested_by.toLowerCase() === me ? tr("Cancelar") : tr("Rejeitar")}</Button>
            </span>) },
        ]} />
      </LayerCard>
    </div>
  );
}
