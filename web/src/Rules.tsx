import { useState } from "react";
import { Badge, Button, Empty, LayerCard, Select, Switch, Table, Text } from "@cloudflare/kumo";
import { ListChecksIcon, PlusIcon, TrashIcon } from "@phosphor-icons/react";
import { Change, Confirm, IpRuleDialog, MODE_PT, TARGET_PT, useCanWrite, useWrite, WafRuleDialog, WriteHint } from "./write";
import { api, fmtDt, fmtN, PHASE_LABELS, type Filters, type IpRule, type Rule, type Ruleset } from "./lib";
import { ActionBadge, ErrorBanner, Loading, Mono, useApi } from "./ui";

interface RulesData { rulesets: Ruleset[]; rules: Rule[]; ip_access_rules: IpRule[] }

const pretty = (s: string | null) => { try { return JSON.stringify(JSON.parse(s || ""), null, 2); } catch { return s || ""; } };

type Pending =
  | { kind: "rule"; rule: Rule; enabled: boolean; action: string }
  | { kind: "delete-ip"; rule: IpRule }
  | { kind: "delete-waf"; rule: Rule };

export function Rules({ zoneId, onFilter }: { zoneId: string; onFilter: (f: Filters, hours?: number) => void }) {
  const [reload, setReload] = useState(0);
  const { data, error, loading } = useApi(() => api<RulesData>(`/api/zones/${zoneId}/rules`), [zoneId, reload]);
  const { can, catalog } = useCanWrite();
  const write = useWrite();
  const [pending, setPending] = useState<Pending | null>(null);
  const [newIp, setNewIp] = useState(false);
  const [newWaf, setNewWaf] = useState(false);
  const done = () => setReload((n) => n + 1);
  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const byRs = new Map<string, Rule[]>();
  for (const r of data.rules) byRs.set(r.ruleset_id, [...(byRs.get(r.ruleset_id) || []), r]);
  const zoneRs = data.rulesets.filter((r) => r.kind === "zone");
  const managed = data.rulesets.filter((r) => r.kind !== "zone");

  return (
    <div className="flex flex-col gap-4">
      <WriteHint />
      <IpRuleDialog open={newIp} onOpenChange={setNewIp} zoneId={zoneId} onDone={done} />
      <WafRuleDialog open={newWaf} onOpenChange={setNewWaf} zoneId={zoneId} onDone={done} />
      <Confirm open={!!pending} onOpenChange={(o) => !o && setPending(null)}
        title={pending?.kind === "delete-ip" ? "Remover regra de IP?" : pending?.kind === "delete-waf" ? "Remover regra do WAF?" : "Alterar regra do WAF?"}
        danger={pending?.kind === "delete-ip" || pending?.kind === "delete-waf" || (pending?.kind === "rule" && (!pending.enabled || pending.action === "log"))}
        confirmLabel={pending?.kind === "delete-ip" || pending?.kind === "delete-waf" ? "Remover" : "Aplicar"}
        onConfirm={async () => {
          if (!pending) return;
          if (pending.kind === "delete-ip") await write(`/api/zones/${zoneId}/write/ip-rules/${pending.rule.id}`, "DELETE");
          else if (pending.kind === "delete-waf") await write(`/api/zones/${zoneId}/write/waf-rules/${pending.rule.id}`, "DELETE");
          else await write(`/api/zones/${zoneId}/write/waf-rules/${pending.rule.id}`, "PATCH", { enabled: pending.enabled, action: pending.action });
          done();
        }}>
        {pending?.kind === "delete-ip" && (
          <Text>{MODE_PT[pending.rule.mode] || pending.rule.mode} · {TARGET_PT[pending.rule.target] || pending.rule.target} <Mono>{pending.rule.value}</Mono></Text>
        )}
        {pending?.kind === "delete-waf" && (
          <>
            <Text bold>{pending.rule.description || pending.rule.id}</Text>
            <pre className="overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-kumo-recessed px-3 py-2 font-mono text-xs">{pending.rule.expression}</pre>
          </>
        )}
        {pending?.kind === "rule" && (
          <>
            <Text bold>{pending.rule.description || pending.rule.id}</Text>
            {pending.action !== pending.rule.action && <Change label="Ação" from={MODE_PT[pending.rule.action || ""] || pending.rule.action} to={MODE_PT[pending.action] || pending.action} />}
            {pending.enabled !== !!pending.rule.enabled && <Change label="Estado" from={pending.rule.enabled ? "ativa" : "desativada"} to={pending.enabled ? "ativa" : "desativada"} />}
            {pending.action !== pending.rule.action && pending.rule.action === "skip" && (
              <Text variant="secondary" size="sm">Os parâmetros do skip serão removidos.</Text>
            )}
          </>
        )}
      </Confirm>
      {zoneRs.length === 0 && (
        <LayerCard>
          <Empty icon={<ListChecksIcon size={40} />} title="Nenhum ruleset de zona" description="Esta zona não tem regras próprias ou o token não tem permissão de leitura." />
          {can && <div className="flex justify-center pb-4"><Button size="sm" variant="primary" icon={<PlusIcon />} onClick={() => setNewWaf(true)}>Criar primeira regra do WAF</Button></div>}
        </LayerCard>
      )}

      {zoneRs.map((rs) => {
        const rules = byRs.get(rs.id) || [];
        return (
          <LayerCard key={rs.id}>
            <LayerCard.Secondary className="flex flex-wrap items-center justify-between gap-2">
              <span>{PHASE_LABELS[rs.phase] || rs.name}</span>
              <div className="flex items-center gap-2">
                <Text variant="mono-secondary">{rs.phase} · v{rs.version || "?"} · {fmtDt(rs.last_updated)}</Text>
                {can && rs.phase === "http_request_firewall_custom" && (
                  <Button size="xs" variant="primary" icon={<PlusIcon />} onClick={() => setNewWaf(true)}>Nova regra</Button>
                )}
              </div>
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
                    {can && rs.phase === "http_request_firewall_custom" && catalog ? (
                      <>
                        <Select aria-label="Ação da regra" size="xs" className="w-40" value={r.action || ""}
                          items={Object.fromEntries([...new Set([r.action || "", ...catalog.wafActions])].filter(Boolean).map((a) => [a, MODE_PT[a] || a]))}
                          onValueChange={(v) => v !== r.action && setPending({ kind: "rule", rule: r, enabled: !!r.enabled, action: String(v) })} />
                        <Switch size="sm" label={r.enabled ? "Ativa" : "Desativada"} controlFirst={false} checked={!!r.enabled}
                          onCheckedChange={(on) => setPending({ kind: "rule", rule: r, enabled: on, action: r.action || "" })} />
                      </>
                    ) : (
                      <>
                        <ActionBadge action={r.action} />
                        <Badge variant={r.enabled ? "success" : "neutral"} appearance="dot">{r.enabled ? "Ativa" : "Desativada"}</Badge>
                      </>
                    )}
                    <Text variant="secondary" size="xs">{fmtN(r.hits_7d)} hits/7d</Text>
                    {can && rs.phase === "http_request_firewall_custom" && (
                      <Button size="xs" variant="ghost" icon={<TrashIcon />} onClick={() => setPending({ kind: "delete-waf", rule: r })}>Remover</Button>
                    )}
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
        <LayerCard.Secondary className="flex flex-wrap items-center justify-between gap-2">
          <span>IP Access Rules</span>
          <div className="flex items-center gap-2">
            <Text variant="mono-secondary">{data.ip_access_rules.length} regras</Text>
            {can && <Button size="xs" variant="primary" icon={<PlusIcon />} onClick={() => setNewIp(true)}>Nova regra</Button>}
          </div>
        </LayerCard.Secondary>
        <LayerCard.Primary className={data.ip_access_rules.length ? "p-0" : ""}>
          {data.ip_access_rules.length === 0 ? <Text variant="secondary">Nenhuma IP Access Rule.</Text> : (
            <Table>
              <Table.Header><Table.Row>
                <Table.Head>Modo</Table.Head><Table.Head>Alvo</Table.Head><Table.Head>Valor</Table.Head>
                <Table.Head>Escopo</Table.Head><Table.Head>Notas</Table.Head><Table.Head>Modificada</Table.Head>{can && <Table.Head />}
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
                    {can && (
                      <Table.Cell>
                        {r.scope === "zone" || !r.scope ? (
                          <Button size="xs" variant="ghost" shape="square" aria-label="Remover regra" icon={<TrashIcon />}
                            onClick={() => setPending({ kind: "delete-ip", rule: r })} />
                        ) : <Text variant="secondary" size="xs">conta</Text>}
                      </Table.Cell>
                    )}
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
