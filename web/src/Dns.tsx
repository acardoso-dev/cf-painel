import { useMemo, useState } from "react";
import { Badge, Button, Grid, Input, LayerCard, Select, Switch, Table, Text } from "@cloudflare/kumo";
import { CloudIcon, MagnifyingGlassIcon, PencilSimpleIcon } from "@phosphor-icons/react";
import { Change, Confirm, useCanWrite, useWrite, WriteHint } from "./write";

const TTLS: Record<string, string> = { "1": "auto", "60": "1 min", "300": "5 min", "600": "10 min", "1800": "30 min", "3600": "1 h", "7200": "2 h", "18000": "5 h", "43200": "12 h", "86400": "1 dia" };
const PROXY = ["A", "AAAA", "CNAME"], EDIT = ["A", "AAAA", "CNAME", "TXT"];

function EditDialog({ zoneId, rec, onClose, onDone }: { zoneId: string; rec: DnsRecord | null; onClose: () => void; onDone: () => void }) {
  const write = useWrite();
  const [content, setContent] = useState("");
  const [ttl, setTtl] = useState("1");
  const [comment, setComment] = useState("");
  const [key, setKey] = useState<string | null>(null);
  if (rec && key !== rec.id) { setKey(rec.id); setContent(rec.content); setTtl(String(rec.ttl)); setComment(rec.comment || ""); }
  return (
    <Confirm open={!!rec} onOpenChange={(o) => { if (!o) { onClose(); setKey(null); } }} title={`Editar ${rec?.type} ${rec?.name}`}
      onConfirm={async () => {
        if (!rec) return;
        const body: Record<string, unknown> = {};
        if (content !== rec.content) body.content = content;
        if (Number(ttl) !== rec.ttl) body.ttl = Number(ttl);
        if (comment !== (rec.comment || "")) body.comment = comment;
        await write(`/api/zones/${zoneId}/write/dns/${rec.id}`, "PATCH", body);
        onDone();
      }}>
      <Input label={tr("Conteúdo")} value={content} onChange={(e) => setContent(e.target.value)} />
      <Select label={tr("TTL")} value={ttl} onValueChange={(v) => setTtl(String(v))} items={TTLS} />
      <Input label={tr("Comentário")} value={comment} onChange={(e) => setComment(e.target.value)} />
      {rec && content !== rec.content && <Change label={tr("Conteúdo")} from={rec.content} to={content} />}
    </Confirm>
  );
}
import { api, fmtDt, fmtN, type DnsRecord } from "./lib";
import { ErrorBanner, Kpi, Loading, Mono, useApi } from "./ui";
import { tr } from "./i18n";
import { FilterBar, type FilterSel } from "./filters";
import { DnsQueries, MailAuth } from "./DnsInsights";

export function Dns({ zoneId }: { zoneId: string }) {
  const [reload, setReload] = useState(0);
  const { data, error, loading } = useApi(() => api<DnsRecord[]>(`/api/zones/${zoneId}/dns`), [zoneId, reload]);
  const { can } = useCanWrite();
  const write = useWrite();
  const [editing, setEditing] = useState<DnsRecord | null>(null);
  const [proxyChange, setProxyChange] = useState<{ rec: DnsRecord; on: boolean } | null>(null);
  const done = () => setReload((n) => n + 1);
  const [q, setQ] = useState("");

  const [sel, setSel] = useState<FilterSel>({});
  const list = useMemo(() => {
    const s = q.trim().toLowerCase();
    return (data || []).filter((r) => (!s || `${r.type} ${r.name} ${r.content} ${r.comment || ""}`.toLowerCase().includes(s))
      && (!sel.type?.length || sel.type.includes(r.type))
      && (!sel.proxy?.length || sel.proxy.includes(r.proxied ? "proxied" : "DNS only")));
  }, [data, q, sel]);

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  if (!data) return null;

  const counts: Record<string, number> = {};
  data.forEach((r) => (counts[r.type] = (counts[r.type] || 0) + 1));
  const proxied = data.filter((r) => r.proxied).length;

  return (
    <div className="flex flex-col gap-4">
      <WriteHint />
      <EditDialog zoneId={zoneId} rec={editing} onClose={() => setEditing(null)} onDone={done} />
      <Confirm open={!!proxyChange} onOpenChange={(o) => !o && setProxyChange(null)}
        title={proxyChange?.on ? tr("Ligar o proxy da Cloudflare?") : "Desligar o proxy (DNS only)?"} danger={!proxyChange?.on}
        onConfirm={async () => {
          if (!proxyChange) return;
          await write(`/api/zones/${zoneId}/write/dns/${proxyChange.rec.id}`, "PATCH", { proxied: proxyChange.on });
          done();
        }}>
        {proxyChange && <Change label={`${proxyChange.rec.type} ${proxyChange.rec.name}`} from={proxyChange.rec.proxied ? "proxied" : "DNS only"} to={proxyChange.on ? "proxied" : "DNS only"} />}
        <Text variant="secondary" size="sm">{proxyChange?.on
          ? tr("O tráfego passa a ser protegido pelo WAF. Confirme que a origem aceita conexões da Cloudflare.")
          : tr("O IP da origem fica exposto e o tráfego deixa de passar pelo WAF.")}</Text>
      </Confirm>
      <Grid variant="3up" gap="sm">
        <Kpi label={tr("Registros")} value={fmtN(data.length)} sub={Object.entries(counts).map(([t, n]) => `${t}: ${n}`).join(" · ")} />
        <Kpi label={tr("Proxied")} value={fmtN(proxied)} sub={tr("protegidos pelo WAF/CDN")} />
        <Kpi label={tr("DNS only")} value={fmtN(data.length - proxied)} sub={tr("expostos direto, sem WAF")} />
      </Grid>

      <FilterBar value={sel} onChange={setSel} fields={[
        { key: "type", label: tr("Tipo"), options: Object.entries(counts).sort((a, b) => b[1] - a[1]).map(([value, n]) => ({ value, n })) },
        { key: "proxy", label: tr("Proxy"), options: [{ value: "proxied", n: proxied }, { value: "DNS only", n: data.length - proxied }] },
      ]} />

      <div className="max-w-md">
        <Input size="sm" className="w-full" aria-label={tr("Filtrar registros")} placeholder={tr("Filtrar por nome, conteúdo ou tipo…")} value={q} onChange={(e) => setQ(e.target.value)} />
      </div>

      <LayerCard className="overflow-hidden p-0">
        <div className="overflow-x-auto">
          <Table>
            <Table.Header><Table.Row>
              <Table.Head>{tr("Tipo")}</Table.Head><Table.Head>{tr("Nome")}</Table.Head><Table.Head>{tr("Conteúdo")}</Table.Head>
              <Table.Head>{tr("Proxy")}</Table.Head><Table.Head>{tr("TTL")}</Table.Head><Table.Head>{tr("Comentário")}</Table.Head><Table.Head>{tr("Modificado")}</Table.Head>{can && <Table.Head />}
            </Table.Row></Table.Header>
            <Table.Body>
              {list.map((r, i) => (
                <Table.Row key={`${r.name}-${r.type}-${i}`}>
                  <Table.Cell><Badge variant="outline">{r.type}</Badge></Table.Cell>
                  <Table.Cell><Mono>{r.name}</Mono></Table.Cell>
                  <Table.Cell className="max-w-80 truncate" title={r.content}><Mono>{r.content}</Mono></Table.Cell>
                  <Table.Cell>
                    {can && PROXY.includes(r.type) ? (
                      <Switch size="sm" label={r.proxied ? "Proxied" : "DNS only"} controlFirst checked={!!r.proxied}
                        onCheckedChange={(on) => setProxyChange({ rec: r, on })} />
                    ) : r.proxied
                      ? <Badge variant="orange" icon={<CloudIcon weight="fill" />}>{tr("Proxied")}</Badge>
                      : <Badge variant="neutral">{tr("DNS only")}</Badge>}
                  </Table.Cell>
                  <Table.Cell className="tabular-nums">{r.ttl === 1 ? "auto" : r.ttl}</Table.Cell>
                  <Table.Cell className="max-w-56 truncate">{r.comment}</Table.Cell>
                  <Table.Cell className="whitespace-nowrap">{fmtDt(r.modified_on)}</Table.Cell>
                  {can && (
                    <Table.Cell>
                      {EDIT.includes(r.type) && <Button size="xs" variant="ghost" shape="square" aria-label={tr("Editar registro")} icon={<PencilSimpleIcon />} onClick={() => setEditing(r)} />}
                    </Table.Cell>
                  )}
                </Table.Row>
              ))}
            </Table.Body>
          </Table>
          {list.length === 0 && (
            <div className="flex items-center gap-2 p-4 text-kumo-subtle"><MagnifyingGlassIcon /><Text variant="secondary">{tr("Nenhum registro encontrado.")}</Text></div>
          )}
        </div>
      </LayerCard>
      <MailAuth zoneId={zoneId} />
      <DnsQueries zoneId={zoneId} />
    </div>
  );
}
