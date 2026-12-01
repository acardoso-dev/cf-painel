import { TrustedBadge } from "./Trusted";
import { DecodeInline } from "./Soc";
import { useEffect, useState } from "react";
import { Badge, Button, Dialog, Empty, InlineCopyText, Input, LayerCard, Pagination, Table, Text } from "@cloudflare/kumo";
import { DownloadSimpleIcon, FunnelIcon, MagnifyingGlassIcon, ShieldCheckIcon, XIcon } from "@phosphor-icons/react";
import { api, fmtDt, FILTER_LABELS, qs, type Filters, type SecEvent } from "./lib";
import { ActionBadge, ErrorBanner, IpLink, Loading, Mono, useApi } from "./ui";
import { tr } from "./i18n";
import { FilterBar, SavedFilters, type FilterSel } from "./filters";

const PER_PAGE = 50;
const ACTIONS = ["block", "managed_challenge", "challenge", "jschallenge", "log", "skip", "allow", "connectionClose"];

export function Events({
  zoneId, hours, filters, setFilters, onInvestigate,
}: { zoneId: string; hours: number; filters: Filters; setFilters: (f: Filters) => void; onInvestigate: (ip: string) => void }) {
  const [page, setPage] = useState(1);
  const [draft, setDraft] = useState({ q: filters.q || "", ip: filters.ip || "", path: filters.path || "" });
  const [selected, setSelected] = useState<SecEvent | null>(null);

  useEffect(() => { setPage(1); setDraft({ q: filters.q || "", ip: filters.ip || "", path: filters.path || "" }); }, [filters, zoneId, hours]);

  const params = { hours, ...filters };
  const { data, error, loading } = useApi(
    () => api<{ total: number; rows: SecEvent[] }>(
      `/api/zones/${zoneId}/events${qs({ ...params, limit: PER_PAGE, offset: (page - 1) * PER_PAGE })}`,
    ),
    [zoneId, hours, JSON.stringify(filters), page],
  );

  // Opções dos chips (valores existentes no período, com contagem), vindas do resumo da zona.
  const facets = useApi(
    () => api<{ byAction: { key: string; n: number }[]; bySource: { key: string; n: number }[]; countries: { key: string; n: number }[]; hosts: { key: string; n: number }[] }>(
      `/api/zones/${zoneId}/summary${qs({ hours })}`),
    [zoneId, hours],
  ).data;
  const chipKeys = ["action", "source", "country", "host", "method"] as const;
  const opt = (a?: { key: string; n: number }[]) => (a || []).map((x) => ({ value: String(x.key), n: x.n }));
  const chipFields = [
    { key: "action", label: tr("Ação"), options: opt(facets?.byAction).length ? opt(facets?.byAction) : ACTIONS.map((value) => ({ value })) },
    { key: "source", label: tr("Serviço"), options: opt(facets?.bySource) },
    { key: "country", label: tr("País"), options: opt(facets?.countries) },
    { key: "host", label: "Host", options: opt(facets?.hosts) },
    { key: "method", label: tr("Método"), options: ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"].map((value) => ({ value })) },
  ];
  const chipSel: FilterSel = {};
  for (const k of chipKeys) if (filters[k]) chipSel[k] = String(filters[k]).split(",").filter(Boolean);
  const setChips = (v: FilterSel) => {
    const next: Filters = { ...filters };
    for (const k of chipKeys) { if (v[k]?.length) next[k] = v[k].join(","); else delete next[k]; }
    setFilters(next);
  };

  const apply = (patch: Filters = {}) => {
    const next: Filters = { ...filters, ...draft, ...patch };
    for (const k of Object.keys(next) as (keyof Filters)[]) if (!next[k]) delete next[k];
    setFilters(next);
  };
  const remove = (k: keyof Filters) => { const n = { ...filters }; delete n[k]; setFilters(n); };
  const csvHref = `/api/zones/${zoneId}/events.csv${qs(params)}`;

  return (
    <div className="flex flex-col gap-3">
      <form
        className="flex flex-wrap items-end gap-2"
        onSubmit={(e) => { e.preventDefault(); apply(); }}
      >
        <div className="min-w-64 flex-1">
          <Input
            size="sm" className="w-full" aria-label={tr("Busca")} placeholder={tr("Buscar em path, query, user-agent, IP, Ray ID…")}
            value={draft.q} onChange={(e) => setDraft({ ...draft, q: e.target.value })}
          />
        </div>
        <div className="w-40">
          <Input size="sm" className="w-full" aria-label={tr("IP")} placeholder={tr("IP")} value={draft.ip} onChange={(e) => setDraft({ ...draft, ip: e.target.value })} />
        </div>
        <div className="w-44">
          <Input size="sm" className="w-full" aria-label={tr("Path")} placeholder={tr("Path contém…")} value={draft.path} onChange={(e) => setDraft({ ...draft, path: e.target.value })} />
        </div>
        <Button type="submit" size="sm" variant="primary" icon={<MagnifyingGlassIcon />}>{tr("Filtrar")}</Button>
        <Button size="sm" variant="outline" icon={<DownloadSimpleIcon />} onClick={() => { window.location.href = csvHref; }}>
          {tr("CSV")}
        </Button>
      </form>

      <div className="flex flex-wrap items-center gap-2">
        <FilterBar fields={chipFields} value={chipSel} onChange={setChips} />
        <SavedFilters storageKey="events-filter-sets" current={filters} onApply={(v) => { setDraft({ q: v.q || "", ip: v.ip || "", path: v.path || "" }); setFilters(v); }} />
      </div>

      {Object.keys(filters).filter((k) => !(chipKeys as readonly string[]).includes(k)).length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <FunnelIcon className="text-kumo-subtle" />
          {(Object.entries(filters) as [keyof Filters, string][]).filter(([k]) => !(chipKeys as readonly string[]).includes(k)).map(([k, v]) => (
            <button key={k} type="button" onClick={() => remove(k)} className="cursor-pointer" title={tr("Remover filtro")}>
              <Badge variant="outline" icon={<XIcon />}>{`${FILTER_LABELS[k] || k}: ${v}`}</Badge>
            </button>
          ))}
          <Button size="xs" variant="ghost" onClick={() => setFilters({})}>{tr("Limpar tudo")}</Button>
        </div>
      )}

      {error ? <ErrorBanner message={error} /> : loading && !data ? <Loading /> : data && data.rows.length === 0 ? (
        <LayerCard>
          <Empty icon={<ShieldCheckIcon size={40} />} title={tr("Nenhum evento")} description={tr("Nenhum evento de segurança para os filtros e o período escolhidos.")} />
        </LayerCard>
      ) : data ? (
        <>
          <LayerCard className="overflow-hidden p-0">
            <div className="overflow-x-auto">
              <Table>
                <Table.Header>
                  <Table.Row>
                    <Table.Head>{tr("Data/hora")}</Table.Head>
                    <Table.Head>{tr("Ação")}</Table.Head>
                    <Table.Head>{tr("Serviço")}</Table.Head>
                    <Table.Head>{tr("IP")}</Table.Head>
                    <Table.Head>{tr("País")}</Table.Head>
                    <Table.Head>{tr("Requisição")}</Table.Head>
                    <Table.Head>{tr("Regra")}</Table.Head>
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {data.rows.map((e, i) => (
                    <Table.Row key={`${e.ray_name}-${e.rule_id}-${i}`} className="cursor-pointer" onClick={() => setSelected(e)}>
                      <Table.Cell className="whitespace-nowrap"><Mono>{fmtDt(e.datetime)}</Mono></Table.Cell>
                      <Table.Cell><ActionBadge action={e.action} /></Table.Cell>
                      <Table.Cell className="whitespace-nowrap">{e.source || "—"}</Table.Cell>
                      <Table.Cell><IpLink ip={e.client_ip} onInvestigate={onInvestigate} /></Table.Cell>
                      <Table.Cell>{e.country || "—"}</Table.Cell>
                      <Table.Cell className="max-w-96 truncate" title={`${e.method || ""} ${e.host || ""}${e.path || ""}${e.query || ""}`}>
                        <Mono><span className="text-kumo-subtle">{e.method} </span>{e.host}{e.path}{e.query}</Mono>
                      </Table.Cell>
                      <Table.Cell className="max-w-72 truncate" title={e.rule_description || e.description || e.rule_id}>
                        {e.rule_description || e.description || e.rule_id || "—"}
                      </Table.Cell>
                    </Table.Row>
                  ))}
                </Table.Body>
              </Table>
            </div>
          </LayerCard>
          <Pagination page={page} setPage={setPage} perPage={PER_PAGE} totalCount={data.total} />
        </>
      ) : null}

      <Dialog.Root open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        <Dialog size="xl" className="p-6">
          {selected && (
            <EventDetails
              e={selected}
              onFilter={(f) => { setSelected(null); setFilters({ ...filters, ...f }); }}
              onInvestigate={(ip) => { setSelected(null); onInvestigate(ip); }}
            />
          )}
        </Dialog>
      </Dialog.Root>
    </div>
  );
}

function EventDetails({ e, onFilter, onInvestigate }: { e: SecEvent; onFilter: (f: Filters) => void; onInvestigate: (ip: string) => void }) {
  const rows: [string, React.ReactNode][] = [
    ["Data/hora", fmtDt(e.datetime)],
    ["Ray ID", e.ray_name ? <InlineCopyText>{e.ray_name}</InlineCopyText> : null],
    [tr("Ação"), <ActionBadge action={e.action} />],
    [tr("Serviço (source)"), e.source],
    [tr("Regra"), e.rule_description || e.description],
    ["Rule ID", e.rule_id ? <InlineCopyText>{e.rule_id}</InlineCopyText> : null],
    ["Ruleset ID", e.ruleset_id],
    ["IP", e.client_ip ? <><InlineCopyText>{e.client_ip}</InlineCopyText><TrustedBadge ip={e.client_ip} asn={e.client_asn} /></> : null],
    [tr("País"), e.country],
    ["ASN", e.client_asn ? tr("AS{0} {1}", [e.client_asn, e.client_asn_desc || ""]) : null],
    ["Host", e.host], [tr("Método"), e.method], ["Path", e.path], ["Query", e.query],
    ["User-Agent", e.user_agent],
    ["Status edge", e.edge_status], [tr("Status origem"), e.origin_status], ["Sample interval", e.sample_interval],
  ];
  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-start justify-between gap-4">
        <div>
          <Dialog.Title className="text-xl font-semibold">{tr("Detalhes do evento")}</Dialog.Title>
          <Dialog.Description className="text-kumo-subtle">{fmtDt(e.datetime)} · {e.host}{e.path}</Dialog.Description>
        </div>
        <Dialog.Close
          aria-label={tr("Fechar")}
          render={(p) => <Button {...p} variant="ghost" shape="square" icon={<XIcon />} aria-label={tr("Fechar")} />}
        />
      </div>
      <dl className="grid grid-cols-[160px_minmax(0,1fr)] gap-x-4 gap-y-2">
        {rows.filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => (
          <div key={k} className="contents">
            <dt><Text variant="secondary" size="sm">{k}</Text></dt>
            <dd className="break-words font-mono text-[13px]">{v}</dd>
          </div>
        ))}
      </dl>
      <DecodeInline parts={[["Path", e.path], ["Query", e.query], ["User-Agent", e.user_agent]]} />
      <div className="flex flex-wrap gap-2">
        {e.client_ip && <Button size="sm" variant="primary" onClick={() => onInvestigate(e.client_ip!)}>{tr("Investigar IP")}</Button>}
        {e.client_ip && <Button size="sm" variant="secondary" onClick={() => onFilter({ ip: e.client_ip! })}>{tr("Todos os eventos deste IP")}</Button>}
        {e.rule_id && <Button size="sm" variant="secondary" onClick={() => onFilter({ rule: e.rule_id })}>{tr("Todos desta regra")}</Button>}
      </div>
    </div>
  );
}
