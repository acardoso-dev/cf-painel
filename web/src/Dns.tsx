import { useMemo, useState } from "react";
import { Badge, Grid, Input, LayerCard, Table, Text } from "@cloudflare/kumo";
import { CloudIcon, MagnifyingGlassIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, type DnsRecord } from "./lib";
import { ErrorBanner, Kpi, Loading, Mono, useApi } from "./ui";

export function Dns({ zoneId }: { zoneId: string }) {
  const { data, error, loading } = useApi(() => api<DnsRecord[]>(`/api/zones/${zoneId}/dns`), [zoneId]);
  const [q, setQ] = useState("");

  const list = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (data || []).filter((r) => !s || `${r.type} ${r.name} ${r.content} ${r.comment || ""}`.toLowerCase().includes(s));
  }, [data, q]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const counts: Record<string, number> = {};
  data.forEach((r) => (counts[r.type] = (counts[r.type] || 0) + 1));
  const proxied = data.filter((r) => r.proxied).length;

  return (
    <div className="flex flex-col gap-4">
      <Grid variant="3up" gap="sm">
        <Kpi label="Registros" value={fmtN(data.length)} sub={Object.entries(counts).map(([t, n]) => `${t}: ${n}`).join(" · ")} />
        <Kpi label="Proxied" value={fmtN(proxied)} sub="protegidos pelo WAF/CDN" />
        <Kpi label="DNS only" value={fmtN(data.length - proxied)} sub="expostos direto, sem WAF" />
      </Grid>

      <div className="max-w-md">
        <Input size="sm" className="w-full" aria-label="Filtrar registros" placeholder="Filtrar por nome, conteúdo ou tipo…" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>

      <LayerCard className="overflow-hidden p-0">
        <div className="overflow-x-auto">
          <Table>
            <Table.Header><Table.Row>
              <Table.Head>Tipo</Table.Head><Table.Head>Nome</Table.Head><Table.Head>Conteúdo</Table.Head>
              <Table.Head>Proxy</Table.Head><Table.Head>TTL</Table.Head><Table.Head>Comentário</Table.Head><Table.Head>Modificado</Table.Head>
            </Table.Row></Table.Header>
            <Table.Body>
              {list.map((r, i) => (
                <Table.Row key={`${r.name}-${r.type}-${i}`}>
                  <Table.Cell><Badge variant="outline">{r.type}</Badge></Table.Cell>
                  <Table.Cell><Mono>{r.name}</Mono></Table.Cell>
                  <Table.Cell className="max-w-80 truncate" title={r.content}><Mono>{r.content}</Mono></Table.Cell>
                  <Table.Cell>
                    {r.proxied
                      ? <Badge variant="orange" icon={<CloudIcon weight="fill" />}>Proxied</Badge>
                      : <Badge variant="neutral">DNS only</Badge>}
                  </Table.Cell>
                  <Table.Cell className="tabular-nums">{r.ttl === 1 ? "auto" : r.ttl}</Table.Cell>
                  <Table.Cell className="max-w-56 truncate">{r.comment}</Table.Cell>
                  <Table.Cell className="whitespace-nowrap">{fmtDt(r.modified_on)}</Table.Cell>
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
          {list.length === 0 && (
            <div className="flex items-center gap-2 p-4 text-kumo-subtle"><MagnifyingGlassIcon /><Text variant="secondary">Nenhum registro encontrado.</Text></div>
          )}
        </div>
      </LayerCard>
    </div>
  );
}
