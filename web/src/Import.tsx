// Importação de logs do SIEM (CSV do Microsoft Sentinel, tabela Cloudflare_CL) para domínios sem credencial da API.

import { useMemo, useRef, useState } from "react";
import { Badge, Banner, Button, Dialog, Input, Select, Text, useKumoToastManager } from "@cloudflare/kumo";
import { TrashIcon, UploadSimpleIcon } from "@phosphor-icons/react";
import { api, fmtDt, fmtN } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { mapRow, parseCsv, toRecords, type Rec } from "../../shared/siemcsv";
import { tr } from "./i18n";

interface ZoneRow { zone_id: string; name: string; note: string | null; created_at: string; created_by: string; events: number }
interface BatchRow { id: number; zone_id: string; filename: string | null; rows_total: number; rows_imported: number; rows_duplicate: number; rows_skipped: number; period_from: string | null; period_to: string | null; tz_offset_min: number; status: string; created_at: string; created_by: string }
interface Overview { zones: ZoneRow[]; batches: BatchRow[]; retention_days: number }

const TZ: Record<string, string> = {
  "-180": tr("Brasília (UTC-3)"), "0": "UTC", "-240": tr("Manaus (UTC-4)"), "-300": tr("Acre (UTC-5)"), "-120": tr("Fernando de Noronha (UTC-2)"),
};
const REASON: Record<string, string> = {
  "sem RayID": tr("sem RayID"), "data não reconhecida": tr("data não reconhecida"), "IP inválido": tr("IP inválido"),
  "host inválido": tr("host inválido"), "sem ação de segurança": tr("sem ação de segurança"),
};
const CHUNK = 300;
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));
const send = <T,>(method: string, path: string, body?: unknown) =>
  api<T>(path, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });

interface Parsed { filename: string; records: Rec[]; missing: string[]; columns: number }

export function ImportPage({ onChanged }: { onChanged: () => void }) {
  const toast = useKumoToastManager();
  const [n, setN] = useState(0);
  const { data, error, loading } = useApi(() => api<Overview>("/api/import"), [n]);
  const fileRef = useRef<HTMLInputElement>(null);
  const [parsed, setParsed] = useState<Parsed | null>(null);
  const [parseErr, setParseErr] = useState("");
  const [tz, setTz] = useState("-180");
  const [noAction, setNoAction] = useState(false);
  const [fallback, setFallback] = useState("");
  const [busy, setBusy] = useState<string>("");
  const [progress, setProgress] = useState("");
  const [newZone, setNewZone] = useState("");
  const [del, setDel] = useState<{ kind: "zone" | "batch"; id: string | number; label: string; events: number } | null>(null);
  const [edit, setEdit] = useState<ZoneRow | null>(null);
  const [editForm, setEditForm] = useState({ name: "", note: "" });
  const refresh = () => { setN((x) => x + 1); onChanged(); };

  async function pick(f: File | undefined) {
    setParsed(null); setParseErr("");
    if (!f) return;
    if (f.size > 200 * 1024 * 1024) { setParseErr(tr("Arquivo grande demais (máximo 200 MB). Exporte em partes por período.")); return; }
    try {
      const t = toRecords(parseCsv(await f.text()));
      if (t.missing.length) {
        setParseErr(tr("Não parece um CSV da tabela Cloudflare_CL: faltam as colunas {0}.", [t.missing.join(", ")]));
        return;
      }
      setParsed({ filename: f.name, records: t.records, missing: [], columns: t.headers.length });
    } catch (e) { setParseErr((e as Error).message); }
  }

  const preview = useMemo(() => {
    if (!parsed) return null;
    const o = { tzOffsetMin: Number(tz), includeNoAction: noAction, fallbackZone: fallback.trim().toLowerCase() || null };
    const zones = new Map<string, { rows: Rec[]; from: string; to: string }>();
    const invalid: Record<string, number> = {};
    const actions: Record<string, number> = {};
    let ok = 0;
    for (const r of parsed.records) {
      const m = mapRow(r, o);
      if (!m.ok) { const k = REASON[m.reason] ?? m.reason; invalid[k] = (invalid[k] || 0) + 1; continue; }
      const e = m.ev;
      if (!e.zoneName) { invalid[tr("sem domínio (ZoneName_s)")] = (invalid[tr("sem domínio (ZoneName_s)")] || 0) + 1; continue; }
      ok++;
      actions[e.action || "—"] = (actions[e.action || "—"] || 0) + 1;
      const z = zones.get(e.zoneName) ?? { rows: [], from: e.datetime, to: e.datetime };
      z.rows.push(r);
      if (e.datetime < z.from) z.from = e.datetime;
      if (e.datetime > z.to) z.to = e.datetime;
      zones.set(e.zoneName, z);
    }
    return { ok, invalid, actions, zones: [...zones.entries()].map(([name, v]) => ({ name, count: v.rows.length, from: v.from, to: v.to, rows: v.rows })) };
  }, [parsed, tz, noAction, fallback]);

  async function runImport() {
    if (!parsed || !preview) return;
    setBusy("import");
    const sums = { inserted: 0, duplicate: 0, skipped: 0, old: 0 };
    let batchId = 0;
    try {
      for (const z of preview.zones) {
        const b = await send<{ batch_id: number }>("POST", "/api/import/batches", { zone: z.name, filename: parsed.filename, tzOffsetMin: Number(tz) });
        batchId = b.batch_id;
        for (let i = 0; i < z.rows.length; i += CHUNK) {
          setProgress(`${z.name}: ${fmtN(Math.min(i + CHUNK, z.rows.length))} / ${fmtN(z.rows.length)}`);
          let r: { inserted: number; duplicate: number; skipped: number; out_of_retention: number } | null = null;
          for (let attempt = 0; attempt < 4 && !r; attempt++) {
            try { r = await send("POST", `/api/import/batches/${batchId}/rows`, { rows: z.rows.slice(i, i + CHUNK), includeNoAction: noAction }); }
            catch (e) {
              const msg = (e as Error).message;
              if (/pausad|cota/i.test(msg) && attempt < 3) { setProgress(tr("Cota do D1 no limite; aguardando 30 s…")); await wait(30_000); } else throw e;
            }
          }
          if (r) { sums.inserted += r.inserted; sums.duplicate += r.duplicate; sums.skipped += r.skipped; sums.old += r.out_of_retention; }
        }
        await send("POST", `/api/import/batches/${batchId}/finish`);
        batchId = 0;
      }
      toast.add({ title: tr("Importação concluída"), description: tr("{0} evento(s) novo(s), {1} já existiam, {2} ignorado(s).", [fmtN(sums.inserted), fmtN(sums.duplicate), fmtN(sums.skipped + sums.old)]) });
      setParsed(null); if (fileRef.current) fileRef.current.value = "";
    } catch (e) {
      if (batchId) await send("POST", `/api/import/batches/${batchId}/finish`).catch(() => {});
      toast.add({ title: tr("Importação interrompida"), description: `${(e as Error).message} — ${tr("o que já entrou continua no lote e pode ser removido abaixo.")}` });
    } finally { setBusy(""); setProgress(""); refresh(); }
  }

  async function runDelete() {
    if (!del) return;
    const d = del;
    setBusy("delete"); setProgress(tr("Removendo…"));
    let total = 0;
    try {
      for (let guard = 0; guard < 5000; guard++) {
        const r = await send<{ done: boolean; removed: number }>("DELETE", d.kind === "zone" ? `/api/import/zones/${d.id}` : `/api/import/batches/${d.id}`);
        total += r.removed;
        setProgress(tr("{0} evento(s) removido(s)…", [fmtN(total)]));
        if (r.done) break;
      }
      toast.add({ title: d.kind === "zone" ? tr("Zona removida") : tr("Lote removido"), description: tr("{0} evento(s) apagado(s) do D1.", [fmtN(total)]) });
      setDel(null);
    } catch (e) { toast.add({ title: tr("Falha ao remover"), description: `${(e as Error).message} — ${tr("pode tentar de novo: continua de onde parou.")}` }); }
    finally { setBusy(""); setProgress(""); refresh(); }
  }

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy("act");
    try { await fn(); toast.add({ title: ok }); refresh(); } catch (e) { toast.add({ title: tr("Falha"), description: (e as Error).message }); } finally { setBusy(""); }
  };

  if (loading && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  const zones = data!.zones, batches = data!.batches;
  const zoneName = (id: string) => zones.find((z) => z.zone_id === id)?.name ?? id;
  const needFallback = !!parsed && (preview?.invalid[tr("sem domínio (ZoneName_s)")] ?? 0) > 0;

  return (
    <div className="flex flex-col gap-4">
      <div>
        <Text variant="heading" size="lg" as="h1">{tr("Importar logs do SIEM (CSV)")}</Text>
        <Text variant="secondary" size="sm">
          {tr("Para domínios sem credencial da API: exporte do Sentinel a consulta da tabela Cloudflare_CL (conector legado) e envie o CSV aqui. Os eventos ficam no D1 e alimentam as telas de monitoramento, hunting e relatórios; o que depende da API da Cloudflare (DNS, regras, configurações, coleta automática) fica desligado para essas zonas.")}
        </Text>
      </div>

      <Section title={tr("Enviar CSV")} description={tr("O arquivo é lido no seu navegador; só as colunas usadas pelo painel são enviadas. Reenviar o mesmo arquivo não duplica eventos. E-mails, códigos OAuth e tokens na query string são mascarados.")}>
        <div className="flex flex-col gap-3">
          <input ref={fileRef} type="file" accept=".csv,text/csv" aria-label={tr("Arquivo CSV")} disabled={!!busy}
            onChange={(e) => pick(e.target.files?.[0])} className="text-sm" />
          {parseErr && <ErrorBanner message={parseErr} />}
          {parsed && preview && (
            <>
              <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
                <Kpi label={tr("Linhas no arquivo")} value={fmtN(parsed.records.length)} sub={`${parsed.columns} ${tr("colunas")}`} />
                <Kpi label={tr("Prontas para importar")} value={fmtN(preview.ok)} />
                <Kpi label={tr("Ignoradas")} value={fmtN(Object.values(preview.invalid).reduce((a, b) => a + b, 0))}
                  sub={Object.entries(preview.invalid).map(([k, v]) => `${k}: ${v}`).join(" · ") || undefined} />
                <Kpi label={tr("Ações")} value={Object.keys(preview.actions).length}
                  sub={Object.entries(preview.actions).map(([k, v]) => `${k}: ${v}`).join(" · ")} />
              </div>
              <div className="flex flex-wrap items-end gap-3">
                <label className="flex flex-col gap-1">
                  <Text variant="secondary" size="xs">{tr("Fuso das datas no SIEM")}</Text>
                  <Select aria-label={tr("Fuso das datas no SIEM")} className="w-60" value={tz} onValueChange={(v) => v && setTz(v)} items={TZ} />
                </label>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={noAction} onChange={(e) => setNoAction(e.target.checked)} />
                  {tr("Incluir requisições sem ação de segurança")}
                </label>
                {needFallback && (
                  <label className="flex flex-col gap-1">
                    <Text variant="secondary" size="xs">{tr("Domínio das linhas sem ZoneName_s")}</Text>
                    <Input size="sm" className="w-56" aria-label={tr("Domínio")} placeholder="exemplo.com.br" value={fallback} onChange={(e) => setFallback(e.target.value)} />
                  </label>
                )}
              </div>
              <Text variant="secondary" size="xs">
                {tr("Escolha o fuso em que o SIEM mostra as datas do CSV (o padrão é Brasília). Se os horários no painel ficarem deslocados, remova o lote e importe de novo com o fuso certo.")}
              </Text>
              <DataTable
                rows={preview.zones}
                cols={[
                  { key: "name", label: tr("Domínio"), render: (r) => <Mono>{r.name}</Mono> },
                  { key: "count", label: tr("Eventos"), num: true, render: (r) => fmtN(r.count) },
                  { key: "from", label: tr("De (horário local)"), render: (r) => fmtDt(r.from) },
                  { key: "to", label: tr("Até (horário local)"), render: (r) => fmtDt(r.to) },
                  { key: "isnew", label: tr("Situação"), render: (r) => zones.some((z) => z.name === r.name) ? <Badge variant="neutral">{tr("zona já importada: acrescenta")}</Badge> : <Badge variant="success">{tr("nova zona")}</Badge> },
                ]}
              />
              <div className="flex items-center gap-3">
                <Button variant="primary" icon={<UploadSimpleIcon />} loading={busy === "import"} disabled={!preview.zones.length || !!busy} onClick={runImport}>
                  {tr("Importar {0} evento(s)", [fmtN(preview.ok)])}
                </Button>
                {busy === "import" && <Text variant="secondary" size="sm">{progress}</Text>}
              </div>
            </>
          )}
        </div>
      </Section>

      <Section title={tr("Zonas importadas")}
        description={tr("Remover uma zona apaga do D1 tudo que pertence a ela: eventos, lotes, incidentes, relatórios (inclusive os arquivos no R2) e configurações. O histórico de auditoria é mantido. Eventos mais antigos que {0} dias saem sozinhos pela retenção do painel.", [data!.retention_days])}
        right={
          <div className="flex items-center gap-2">
            <Input size="xs" className="w-48" aria-label={tr("Novo domínio")} placeholder="exemplo.com.br" value={newZone} onChange={(e) => setNewZone(e.target.value)} />
            <Button size="sm" variant="secondary" disabled={!newZone.trim() || !!busy}
              onClick={() => act(async () => { await send("POST", "/api/import/zones", { name: newZone }); setNewZone(""); }, tr("Zona adicionada"))}>
              {tr("Adicionar zona vazia")}
            </Button>
          </div>
        } flush>
        <DataTable
          rows={zones}
          empty={tr("Nenhuma zona importada ainda.")}
          cols={[
            { key: "name", label: tr("Domínio"), render: (r) => <span className="flex items-center gap-2"><Mono>{r.name}</Mono><Badge variant="neutral">CSV</Badge></span> },
            { key: "note", label: tr("Observação"), render: (r) => r.note || "—" },
            { key: "events", label: tr("Eventos importados"), num: true, render: (r) => fmtN(r.events) },
            { key: "created_at", label: tr("Criada"), render: (r) => `${fmtDt(r.created_at)} · ${r.created_by}` },
            { key: "act", label: "", render: (r) => (
              <span className="flex justify-end gap-2" onClick={(e) => e.stopPropagation()}>
                <Button size="xs" variant="ghost" disabled={!!busy} onClick={() => { setEdit(r); setEditForm({ name: r.name, note: r.note ?? "" }); }}>{tr("Renomear")}</Button>
                <Button size="xs" variant="ghost" icon={<TrashIcon />} disabled={!!busy} onClick={() => setDel({ kind: "zone", id: r.zone_id, label: r.name, events: r.events })}>{tr("Remover zona")}</Button>
              </span>
            ) },
          ]}
        />
      </Section>

      <Section title={tr("Lotes importados")} description={tr("Cada envio de arquivo vira um lote. Remover o lote apaga só os eventos que ele trouxe; eventos que já existiam antes continuam com o lote de origem.")} flush>
        <DataTable
          rows={batches}
          empty={tr("Nenhum lote.")}
          cols={[
            { key: "id", label: "#", num: true },
            { key: "zone", label: tr("Domínio"), render: (r) => <Mono>{zoneName(r.zone_id)}</Mono> },
            { key: "filename", label: tr("Arquivo"), render: (r) => r.filename || "—" },
            { key: "period", label: tr("Período (UTC)"), render: (r) => r.period_from ? `${fmtDt(r.period_from)} → ${fmtDt(r.period_to)}` : "—" },
            { key: "rows_imported", label: tr("Importados"), num: true, render: (r) => fmtN(r.rows_imported) },
            { key: "rows_duplicate", label: tr("Já existiam"), num: true, render: (r) => fmtN(r.rows_duplicate) },
            { key: "rows_skipped", label: tr("Ignorados"), num: true, render: (r) => fmtN(r.rows_skipped) },
            { key: "status", label: tr("Situação"), render: (r) => <Badge variant={r.status === "done" ? "success" : "warning"}>{r.status === "done" ? tr("concluído") : r.status === "deleting" ? tr("removendo") : tr("incompleto")}</Badge> },
            { key: "tz", label: tr("Fuso"), render: (r) => TZ[String(r.tz_offset_min)] ?? `UTC${r.tz_offset_min >= 0 ? "+" : ""}${r.tz_offset_min / 60}` },
            { key: "created_at", label: tr("Enviado"), render: (r) => `${fmtDt(r.created_at)} · ${r.created_by}` },
            { key: "act", label: "", render: (r) => (
              <span className="flex justify-end" onClick={(e) => e.stopPropagation()}>
                <Button size="xs" variant="ghost" icon={<TrashIcon />} disabled={!!busy}
                  onClick={() => setDel({ kind: "batch", id: r.id, label: `#${r.id} ${r.filename ?? ""}`.trim(), events: r.rows_imported })}>{tr("Remover lote")}</Button>
              </span>
            ) },
          ]}
        />
      </Section>

      <Dialog.Root open={!!del} onOpenChange={(o) => { if (!o && !busy) setDel(null); }}>
        <Dialog size="sm" className="p-6">
          <Dialog.Title className="text-lg font-semibold">{del?.kind === "zone" ? tr("Remover a zona importada?") : tr("Remover o lote?")}</Dialog.Title>
          <Dialog.Description className="mt-2 text-kumo-subtle">
            {del?.kind === "zone"
              ? tr("{0}: a zona e tudo que pertence a ela serão apagados do D1 (cerca de {1} evento(s), incidentes, relatórios e arquivos). Não dá para desfazer; para recuperar, é preciso importar o CSV de novo.", [del?.label ?? "", fmtN(del?.events ?? 0)])
              : tr("Lote {0}: os cerca de {1} evento(s) que ele trouxe serão apagados do D1. Não dá para desfazer.", [del?.label ?? "", fmtN(del?.events ?? 0)])}
          </Dialog.Description>
          {busy === "delete" && <Banner variant="default" title={progress} />}
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="secondary" disabled={busy === "delete"} onClick={() => setDel(null)}>{tr("Cancelar")}</Button>
            <Button variant="destructive" icon={<TrashIcon />} loading={busy === "delete"} onClick={runDelete}>{tr("Remover")}</Button>
          </div>
        </Dialog>
      </Dialog.Root>

      <Dialog.Root open={!!edit} onOpenChange={(o) => { if (!o) setEdit(null); }}>
        <Dialog size="sm" className="p-6">
          <Dialog.Title className="text-lg font-semibold">{tr("Renomear zona importada")}</Dialog.Title>
          <div className="mt-3 flex flex-col gap-3">
            <Input aria-label={tr("Domínio")} value={editForm.name} onChange={(e) => setEditForm({ ...editForm, name: e.target.value })} />
            <Input aria-label={tr("Observação")} placeholder={tr("Observação (opcional)")} value={editForm.note} onChange={(e) => setEditForm({ ...editForm, note: e.target.value })} />
          </div>
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="secondary" onClick={() => setEdit(null)}>{tr("Cancelar")}</Button>
            <Button variant="primary" loading={busy === "act"} onClick={() => act(async () => { await send("PATCH", `/api/import/zones/${edit!.zone_id}`, editForm); setEdit(null); }, tr("Zona atualizada"))}>{tr("Salvar")}</Button>
          </div>
        </Dialog>
      </Dialog.Root>
    </div>
  );
}
