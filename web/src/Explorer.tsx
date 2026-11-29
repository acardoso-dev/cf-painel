// Explorador de eventos: consultas no estilo KQL sobre os eventos coletados da API do WAF.
// O texto digitado é enviado ao Worker, que o interpreta com parser próprio e parâmetros vinculados.
import { useEffect, useMemo, useState } from "react";
import { Badge, Button, Dialog, Empty, Input, LayerCard, Pagination, Select, Table, Text } from "@cloudflare/kumo";
import { BookmarkSimpleIcon, DownloadSimpleIcon, MagnifyingGlassIcon, PlayIcon, TrashIcon, XIcon } from "@phosphor-icons/react";
import { ActionTimeline } from "./charts";
import { api, fmtDt, fmtN, getMe, qs } from "./lib";
import { ActionBadge, DataTable, ErrorBanner, IpLink, Loading, Mono, Section, pct } from "./ui";

interface FieldInfo { name: string; kind: string; label: string; group: boolean; show: boolean; ops: string[] }
interface Schema { fields: FieldInfo[]; flags: string[]; limits: { query: number; conditions: number; inValues: number } }
interface Saved { id: string; name: string; description: string; query: string; builtin: boolean }
type Row = Record<string, any>;
interface EventsResult { query: string; total: number; rows: Row[]; bucket: "hour" | "day"; timeline: { bucket: string; action: string; n: number }[] }
interface GroupsResult { by: string; query: string; groups: { value: string | number | null; events: number; ips: number; mitigated: number; origin_2xx: number; last?: string }[] }

const PER_PAGE = 100;

/** Colunas da tabela de resultados (chave devolvida pela API → campo da consulta). */
const COLS: { key: string; field: string; label: string; def: boolean }[] = [
  { key: "datetime", field: "datetime", label: "Quando", def: true },
  { key: "action", field: "action", label: "Ação", def: true },
  { key: "source", field: "source", label: "Produto", def: false },
  { key: "client_ip", field: "ip", label: "IP", def: true },
  { key: "country", field: "country", label: "País", def: true },
  { key: "client_asn", field: "asn", label: "ASN", def: false },
  { key: "host", field: "host", label: "Host", def: true },
  { key: "method", field: "method", label: "Método", def: false },
  { key: "path", field: "path", label: "Caminho", def: true },
  { key: "query", field: "query", label: "Query", def: false },
  { key: "user_agent", field: "user_agent", label: "User-agent", def: false },
  { key: "edge_status", field: "edge_status", label: "Borda", def: true },
  { key: "origin_status", field: "origin_status", label: "Origem", def: false },
  { key: "rule_id", field: "rule_id", label: "Regra", def: false },
  { key: "attack_score", field: "attack_score", label: "Attack", def: false },
  { key: "bot_score", field: "bot_score", label: "Bot", def: false },
  { key: "ja4", field: "ja4", label: "JA4", def: false },
  { key: "ip_class", field: "ip_class", label: "Classe IP", def: false },
  { key: "mitre", field: "mitre", label: "MITRE", def: true },
  { key: "mitigated", field: "mitigated", label: "Mitigado", def: true },
];

/** Escapa um valor para dentro de aspas na linguagem de consulta. */
const quote = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

export function Explorer({ zoneId, hours, dark, onInvestigate }: { zoneId: string; hours: number; dark: boolean; onInvestigate: (ip: string) => void }) {
  const [draft, setDraft] = useState("");
  const [applied, setApplied] = useState("");
  const [mode, setMode] = useState<"events" | "by">("events");
  const [by, setBy] = useState("action");
  const [page, setPage] = useState(1);
  const [sort, setSort] = useState<{ field: string; dir: "asc" | "desc" }>({ field: "datetime", dir: "desc" });
  const [cols, setCols] = useState<Set<string>>(() => new Set(COLS.filter((c) => c.def).map((c) => c.key)));
  const [selected, setSelected] = useState<Row | null>(null);
  const [saveName, setSaveName] = useState("");
  const [saved, setSaved] = useState<Saved[]>([]);
  const [schema, setSchema] = useState<Schema | null>(null);
  const [data, setData] = useState<EventsResult | GroupsResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const analyst = getMe()?.role === "analyst";

  const base = `/api/zones/${zoneId}/explore`;
  const loadSaved = () => api<{ queries: Saved[] }>(`${base}/saved`).then((r) => setSaved(r.queries)).catch(() => {});
  useEffect(() => { loadSaved(); api<Schema>(`${base}/schema`).then(setSchema).catch(() => {}); }, [zoneId]);

  useEffect(() => {
    let alive = true;
    setLoading(true); setError(null);
    const params = mode === "by"
      ? { hours, q: applied, by }
      : { hours, q: applied, limit: PER_PAGE, offset: (page - 1) * PER_PAGE, sort: sort.field, dir: sort.dir };
    api<EventsResult | GroupsResult>(`${base}${qs(params)}`)
      .then((r) => alive && setData(r))
      .catch((e: Error) => alive && (setError(e.message), setData(null)))
      .finally(() => alive && setLoading(false));
    return () => { alive = false; };
  }, [zoneId, hours, applied, mode, by, page, sort.field, sort.dir]);

  const run = (q = draft) => { setPage(1); setApplied(q.trim()); setDraft(q); };
  const addClause = (field: string, value: string | number | null, negate = false) => {
    if (value === null || value === undefined || value === "") return;
    const isNum = typeof value === "number";
    const isList = field === "mitre";
    const clause = isList ? `${negate ? "not " : ""}mitre has ${value}`
      : isNum ? `${negate ? "not " : ""}${field} == ${value}`
      : `${negate ? "not " : ""}${field} == ${quote(String(value))}`;
    const next = draft.trim() ? `${draft.trim()} and ${clause}` : clause;
    run(next);
  };

  const sortBy = (field: string) => { setPage(1); setSort((s) => s.field === field ? { field, dir: s.dir === "desc" ? "asc" : "desc" } : { field, dir: "desc" }); };

  const save = async () => {
    setNote(null);
    try {
      await api(`${base}/saved`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: saveName, query: draft }) });
      setSaveName(""); setNote("Consulta salva."); loadSaved();
    } catch (e) { setNote((e as Error).message); }
  };
  const remove = async (id: string) => {
    try { await api(`${base}/saved/${encodeURIComponent(id)}`, { method: "DELETE" }); loadSaved(); } catch (e) { setNote((e as Error).message); }
  };

  const items = useMemo(() => ({ "": "Consultas prontas…", ...Object.fromEntries(saved.map((s) => [s.id, `${s.builtin ? "" : "★ "}${s.name}`])) }), [saved]);
  const byItems = useMemo(() => ({
    mitre: "Técnica MITRE",
    ...Object.fromEntries((schema?.fields ?? []).filter((f) => f.group).map((f) => [f.name, f.label])),
  }), [schema]);

  const events = mode === "events" ? (data as EventsResult | null) : null;
  const groups = mode === "by" ? (data as GroupsResult | null) : null;
  const csvHref = `${base}.csv${qs({ hours, q: applied })}`;
  const shown = COLS.filter((c) => cols.has(c.key));

  const cell = (c: (typeof COLS)[number], r: Row) => {
    const v = r[c.key];
    if (c.key === "datetime") return <Mono>{fmtDt(v)}</Mono>;
    if (c.key === "action") return <ActionBadge action={v} />;
    if (c.key === "client_ip") return <IpLink ip={v} onInvestigate={onInvestigate} />;
    if (c.key === "mitigated") return v ? <Badge variant="success">sim</Badge> : <Badge variant="red">não</Badge>;
    if (c.key === "mitre") return <div className="flex flex-wrap gap-1">{String(v || "").split(",").filter(Boolean).map((t) => <Badge key={t} variant="outline">{t}</Badge>)}</div>;
    if (v === null || v === undefined || v === "") return <span className="text-kumo-subtle">—</span>;
    if (c.key === "path") return <Mono>{String(v)}</Mono>;
    return <span>{String(v)}</span>;
  };

  return (
    <div className="flex flex-col gap-3">
      <Text variant="secondary" size="sm">
        Consulte os eventos de segurança como em um SIEM. Combine condições com <Mono>and</Mono>, <Mono>or</Mono>, <Mono>not</Mono> e parênteses.
        Clique em um valor da tabela para filtrar por ele (Alt+clique exclui). A consulta é interpretada no servidor com campos e operadores fixos; nada do que você digita é executado como SQL.
      </Text>

      <form className="flex flex-col gap-2" onSubmit={(e) => { e.preventDefault(); run(); }}>
        <div className="flex flex-wrap items-center gap-2">
          <div className="min-w-72 flex-1">
            <Input
              size="sm" className="w-full font-mono" aria-label="Consulta" maxLength={1500}
              placeholder={`action == block and country in (CN, RU) and path contains ".env"`}
              value={draft} onChange={(e) => setDraft(e.target.value)}
            />
          </div>
          <Button type="submit" size="sm" variant="primary" icon={<PlayIcon />}>Executar</Button>
          <Button type="button" size="sm" variant="ghost" onClick={() => run("")}>Limpar</Button>
          <Button type="button" size="sm" variant="outline" icon={<DownloadSimpleIcon />} onClick={() => { window.location.href = csvHref; }}>CSV</Button>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Select
            aria-label="Consultas prontas" size="sm" className="w-72" value=""
            onValueChange={(v) => { const s = saved.find((x) => x.id === v); if (s) run(s.query); }}
            items={items}
          />
          <Select
            aria-label="Modo" size="sm" className="w-44" value={mode}
            onValueChange={(v) => { setMode(v === "by" ? "by" : "events"); setPage(1); }}
            items={{ events: "Listar eventos", by: "Resumir por…" }}
          />
          {mode === "by" && (
            <Select aria-label="Resumir por" size="sm" className="w-56" value={by} onValueChange={(v) => v && setBy(String(v))} items={byItems} />
          )}
          {analyst && (
            <div className="ml-auto flex items-center gap-2">
              <div className="w-44"><Input size="sm" className="w-full" aria-label="Nome da consulta" placeholder="Nome para salvar" maxLength={60} value={saveName} onChange={(e) => setSaveName(e.target.value)} /></div>
              <Button type="button" size="sm" variant="secondary" icon={<BookmarkSimpleIcon />} disabled={!saveName.trim() || !draft.trim()} onClick={save}>Salvar</Button>
            </div>
          )}
        </div>
        {note && <Text variant="secondary" size="xs">{note}</Text>}
      </form>

      <details className="text-sm">
        <summary className="cursor-pointer text-kumo-subtle">Campos e operadores</summary>
        <div className="mt-2 grid grid-cols-1 gap-x-6 gap-y-1 sm:grid-cols-2 xl:grid-cols-3">
          {(schema?.fields ?? []).map((f) => (
            <div key={f.name} className="flex items-baseline gap-2">
              <button type="button" className="cursor-pointer" onClick={() => setDraft((d) => `${d}${d && !d.endsWith(" ") ? " " : ""}${f.name} `)}><Mono className="text-kumo-link hover:underline">{f.name}</Mono></button>
              <Text variant="secondary" size="xs">{f.label} · {f.ops.join(" ")}</Text>
            </div>
          ))}
        </div>
        {schema && <div className="mt-2"><Text variant="secondary" size="xs">Sinais de hunting (<Mono>flag has</Mono>): {schema.flags.join(", ")}. Técnicas: <Mono>mitre has T1190</Mono>. Listas: <Mono>source in (l7ddos, rateLimit)</Mono>. Vazio: <Mono>origin_status == null</Mono>.</Text></div>}
      </details>

      {applied && <div className="flex items-center gap-2"><MagnifyingGlassIcon className="text-kumo-subtle" /><Mono className="text-kumo-subtle">{applied}</Mono></div>}

      {error ? <ErrorBanner message={error} /> : loading && !data ? <Loading /> : events ? (
        <>
          <Section title={`${fmtN(events.total)} eventos`} description="Eventos por ação ao longo do tempo, para a consulta atual.">
            <ActionTimeline timeline={events.timeline} bucket={events.bucket} hours={hours} dark={dark} height={160} />
          </Section>

          <details className="text-sm">
            <summary className="cursor-pointer text-kumo-subtle">Colunas</summary>
            <div className="mt-2 flex flex-wrap gap-1">
              {COLS.map((c) => (
                <button key={c.key} type="button" className="cursor-pointer" onClick={() => setCols((s) => { const n = new Set(s); if (n.has(c.key)) n.delete(c.key); else n.add(c.key); return n; })}>
                  <Badge variant={cols.has(c.key) ? "primary" : "outline"}>{c.label}</Badge>
                </button>
              ))}
            </div>
          </details>

          {events.rows.length === 0 ? (
            <LayerCard><Empty title="Nenhum evento" description="Nenhum evento para esta consulta e período. Os sinais do WAF (scores, JA4) só existem em eventos coletados depois da versão que os guarda." /></LayerCard>
          ) : (
            <>
              <LayerCard className="overflow-hidden p-0">
                <div className="overflow-x-auto">
                  <Table>
                    <Table.Header>
                      <Table.Row>
                        {shown.map((c) => (
                          <Table.Head key={c.key}>
                            <button type="button" className="cursor-pointer" onClick={() => sortBy(c.field)} title="Ordenar">
                              {c.label}{sort.field === c.field ? (sort.dir === "desc" ? " ↓" : " ↑") : ""}
                            </button>
                          </Table.Head>
                        ))}
                      </Table.Row>
                    </Table.Header>
                    <Table.Body>
                      {events.rows.map((r, i) => (
                        <Table.Row key={`${r.ray_name}-${r.rule_id}-${i}`} className="cursor-pointer" onClick={() => setSelected(r)}>
                          {shown.map((c) => {
                            const filterable = !["datetime", "client_ip", "mitigated"].includes(c.key);
                            return (
                              <Table.Cell
                                key={c.key} className="max-w-80 truncate"
                                title={filterable ? "Clique para filtrar por este valor (Alt+clique exclui)" : undefined}
                                onClick={(ev: React.MouseEvent) => {
                                  if (!filterable) return;
                                  ev.stopPropagation();
                                  addClause(c.field, r[c.key], ev.altKey);
                                }}
                              >
                                {cell(c, r)}
                              </Table.Cell>
                            );
                          })}
                        </Table.Row>
                      ))}
                    </Table.Body>
                  </Table>
                </div>
              </LayerCard>
              <Pagination page={page} setPage={setPage} perPage={PER_PAGE} totalCount={events.total} />
            </>
          )}
        </>
      ) : groups ? (
        <Section title={`Resumo por ${byItems[groups.by as keyof typeof byItems] ?? groups.by}`} description="Clique em uma linha para filtrar a consulta por esse valor." flush>
          <DataTable
            rows={groups.groups.map((g) => ({ ...g, value: g.value === null ? "(vazio)" : String(g.value) }))}
            empty="Sem dados para esta consulta."
            onRow={(g) => { setMode("events"); addClause(groups.by, g.value === "(vazio)" ? null : g.value); }}
            cols={[
              { key: "value", label: byItems[groups.by as keyof typeof byItems] ?? groups.by, className: "max-w-[28rem] truncate", render: (g) => <Mono>{g.value}</Mono> },
              { key: "events", label: "Eventos", num: true, render: (g) => fmtN(g.events) },
              { key: "ips", label: "IPs", num: true, render: (g) => fmtN(g.ips) },
              { key: "mitigated", label: "% mitigado", num: true, render: (g) => pct(g.mitigated, g.events) },
              { key: "origin_2xx", label: "Origem 2xx", num: true, render: (g) => fmtN(g.origin_2xx) },
            ]}
          />
        </Section>
      ) : null}

      {analyst && saved.some((s) => !s.builtin) && (
        <Section title="Minhas consultas salvas" flush>
          <DataTable
            rows={saved.filter((s) => !s.builtin)}
            cols={[
              { key: "name", label: "Nome" },
              { key: "query", label: "Consulta", className: "max-w-[36rem] truncate", render: (s) => <Mono>{s.query}</Mono> },
              { key: "id", label: "", render: (s) => (
                <div className="flex gap-1">
                  <Button size="xs" variant="secondary" onClick={() => run(s.query)}>Executar</Button>
                  <Button size="xs" variant="ghost" shape="square" icon={<TrashIcon />} aria-label="Excluir" onClick={() => remove(s.id)} />
                </div>
              ) },
            ]}
          />
        </Section>
      )}

      <Dialog.Root open={!!selected} onOpenChange={(o) => !o && setSelected(null)}>
        <Dialog size="xl" className="p-6">
          {selected && (
            <div className="flex flex-col gap-4">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <Dialog.Title className="text-xl font-semibold">Detalhes do evento</Dialog.Title>
                  <Dialog.Description className="text-kumo-subtle">{fmtDt(selected.datetime)} · {selected.host}{selected.path}</Dialog.Description>
                </div>
                <Dialog.Close aria-label="Fechar" render={(p) => <Button {...p} variant="ghost" shape="square" icon={<XIcon />} aria-label="Fechar" />} />
              </div>
              <dl className="grid grid-cols-[170px_minmax(0,1fr)] gap-x-4 gap-y-2">
                {Object.entries(selected).filter(([, v]) => v !== null && v !== undefined && v !== "").map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt><Text variant="secondary" size="sm">{k}</Text></dt>
                    <dd className="break-words font-mono text-[13px]">{String(v)}</dd>
                  </div>
                ))}
              </dl>
              {selected.client_ip && <div><Button size="sm" variant="primary" onClick={() => { const ip = selected.client_ip; setSelected(null); onInvestigate(ip); }}>Investigar IP</Button></div>}
            </div>
          )}
        </Dialog>
      </Dialog.Root>
    </div>
  );
}
