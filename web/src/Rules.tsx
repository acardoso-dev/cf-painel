import { Badge, Button, Empty, LayerCard, Table, Text } from "@cloudflare/kumo";
import { ListChecksIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN, PHASE_LABELS, type Filters, type IpRule, type Rule, type Ruleset } from "./lib";
import { ActionBadge, ErrorBanner, Loading, Mono, useApi } from "./ui";

interface RulesData { rulesets: Ruleset[]; rules: Rule[]; ip_access_rules: IpRule[] }

const pretty = (s: string | null) => { try { return JSON.stringify(JSON.parse(s || ""), null, 2); } catch { return s || ""; } };

export function Rules({ zoneId, onFilter }: { zoneId: string; onFilter: (f: Filters, hours?: number) => void }) {
  const { data, error, loading } = useApi(() => api<RulesData>(`/api/zones/${zoneId}/rules`), [zoneId]);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const byRs = new Map<string, Rule[]>();
  for (const r of data.rules) byRs.set(r.ruleset_id, [...(byRs.get(r.ruleset_id) || []), r]);
  const zoneRs = data.rulesets.filter((r) => r.kind === "zone");
  const managed = data.rulesets.filter((r) => r.kind !== "zone");

  return (
    <div className="flex flex-col gap-4">
      {zoneRs.length === 0 && (
        <LayerCard>
          <Empty icon={<ListChecksIcon size={40} />} title="Nenhum ruleset de zona" description="Esta zona não tem regras próprias ou o token não tem permissão de leitura." />
        </LayerCard>
      )}

      {zoneRs.map((rs) => {
        const rules = byRs.get(rs.id) || [];
        return (
          <LayerCard key={rs.id}>
            <LayerCard.Secondary className="flex flex-wrap items-center justify-between gap-2">
              <span>{PHASE_LABELS[rs.phase] || rs.name}</span>
              <Text variant="mono-secondary">{rs.phase} · v{rs.version || "?"} · {fmtDt(rs.last_updated)}</Text>
            </LayerCard.Secondary>
            <LayerCard.Primary className="flex flex-col divide-y divide-kumo-hairline">
              {rules.length === 0 ? <Text variant="secondary">Nenhuma regra neste ruleset.</Text> : rules.map((r) => (
                <div key={r.id} className="grid grid-cols-[2rem_minmax(0,1fr)_auto] gap-3 py-3 first:pt-0 last:pb-0">
                  <Text variant="mono-secondary">#{r.position}</Text>
                  <div className="min-w-0">
                    <Text bold>{r.description || <span className="text-kumo-subtle">(sem descrição)</span>}</Text>
                    <pre className="mt-1.5 overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-kumo-recessed px-3 py-2 font-mono text-xs text-kumo-default">
                      {r.expression}
                    </pre>
                    {r.action_parameters && (
                      <details className="mt-1.5">
                        <summary className="cursor-pointer text-xs text-kumo-subtle">Parâmetros da ação</summary>
                        <pre className="mt-1 overflow-x-auto rounded-md bg-kumo-recessed px-3 py-2 font-mono text-xs">{pretty(r.action_parameters)}</pre>
                      </details>
                    )}
                    {r.ratelimit && (
                      <details className="mt-1.5">
                        <summary className="cursor-pointer text-xs text-kumo-subtle">Rate limit</summary>
                        <pre className="mt-1 overflow-x-auto rounded-md bg-kumo-recessed px-3 py-2 font-mono text-xs">{pretty(r.ratelimit)}</pre>
                      </details>
                    )}
                  </div>
                  <div className="flex flex-col items-end gap-1.5">
                    <ActionBadge action={r.action} />
                    <Badge variant={r.enabled ? "success" : "neutral"} appearance="dot">{r.enabled ? "Ativa" : "Desativada"}</Badge>
                    <Text variant="secondary" size="xs">{fmtN(r.hits_7d)} hits/7d</Text>
                    {r.hits_7d > 0 && (
                      <Button size="xs" variant="ghost" onClick={() => onFilter({ rule: r.id }, 168)}>Ver eventos</Button>
                    )}
                  </div>
                </div>
              ))}
            </LayerCard.Primary>
          </LayerCard>
        );
      })}

      <LayerCard>
        <LayerCard.Secondary className="flex items-center justify-between">
          <span>IP Access Rules</span>
          <Text variant="mono-secondary">{data.ip_access_rules.length} regras</Text>
        </LayerCard.Secondary>
        <LayerCard.Primary className={data.ip_access_rules.length ? "p-0" : ""}>
          {data.ip_access_rules.length === 0 ? <Text variant="secondary">Nenhuma IP Access Rule.</Text> : (
            <Table>
              <Table.Header><Table.Row>
                <Table.Head>Modo</Table.Head><Table.Head>Alvo</Table.Head><Table.Head>Valor</Table.Head>
                <Table.Head>Escopo</Table.Head><Table.Head>Notas</Table.Head><Table.Head>Modificada</Table.Head>
              </Table.Row></Table.Header>
              <Table.Body>
                {data.ip_access_rules.map((r) => (
                  <Table.Row key={r.id}>
                    <Table.Cell><ActionBadge action={r.mode} /></Table.Cell>
                    <Table.Cell>{r.target}</Table.Cell>
                    <Table.Cell><Mono>{r.value}</Mono></Table.Cell>
                    <Table.Cell>{r.scope}</Table.Cell>
                    <Table.Cell className="max-w-64 truncate">{r.notes}</Table.Cell>
                    <Table.Cell>{fmtDt(r.modified_on)}</Table.Cell>
                  </Table.Row>
                ))}
              </Table.Body>
            </Table>
          )}
        </LayerCard.Primary>
      </LayerCard>

      {managed.length > 0 && (
        <LayerCard>
          <LayerCard.Secondary>Rulesets gerenciados disponíveis</LayerCard.Secondary>
          <LayerCard.Primary className="p-0">
            <Table>
              <Table.Header><Table.Row>
                <Table.Head>Nome</Table.Head><Table.Head>Fase</Table.Head><Table.Head>Tipo</Table.Head><Table.Head>Versão</Table.Head>
              </Table.Row></Table.Header>
              <Table.Body>
                {managed.map((r) => (
                  <Table.Row key={r.id}>
                    <Table.Cell>{r.name}</Table.Cell>
                    <Table.Cell><Mono>{r.phase}</Mono></Table.Cell>
                    <Table.Cell><Badge variant="neutral">{r.kind}</Badge></Table.Cell>
                    <Table.Cell>{r.version}</Table.Cell>
                  </Table.Row>
                ))}
              </Table.Body>
            </Table>
          </LayerCard.Primary>
        </LayerCard>
      )}
    </div>
  );
}
