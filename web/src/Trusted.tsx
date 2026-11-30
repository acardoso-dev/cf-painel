// Inventário confiável (whitelist): origens da organização que não geram incidente e ganham selo em todo o painel.

import { useEffect, useState, useSyncExternalStore } from "react";
import { Badge, Banner, Button, Input, Select, Text, useKumoToastManager } from "@cloudflare/kumo";
import { api, fmtDt, fmtN } from "./lib";
import { DataTable, ErrorBanner, Kpi, Loading, Mono, Section, useAnalyst, useApi } from "./ui";
import { findTrusted, type TrustedEntry } from "../../shared/trusted";
import { tr } from "./i18n";

// --- estado global leve: uma consulta compartilhada por todos os selos
let store: TrustedEntry[] = [];
let loaded = false, loading = false;
const subs = new Set<() => void>();
const emit = () => subs.forEach((f) => f());
export async function refreshTrusted() {
  if (loading) return;
  loading = true;
  try { const r = await api<{ items: any[]; config: any[] }>("/api/trusted"); store = [...r.items.filter((x) => !x.expired), ...r.config] as TrustedEntry[]; loaded = true; emit(); }
  catch { /* sem selo se falhar */ } finally { loading = false; }
}
export function useTrusted() {
  const list = useSyncExternalStore((f) => { subs.add(f); return () => { subs.delete(f); }; }, () => store);
  useEffect(() => { if (!loaded) refreshTrusted(); }, []);
  return list;
}

/** Selo verde ao lado de IP/ASN que fazem parte do inventário confiável. */
export function TrustedBadge({ ip, asn }: { ip?: string | null; asn?: string | number | null }) {
  const hit = findTrusted(useTrusted(), ip, asn);
  if (!hit) return null;
  return (
    <span title={`${tr("Inventário confiável")}: ${hit.category}${hit.name ? ` · ${hit.name}` : ""}`}
      className="ml-1.5 inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 text-[11px] font-semibold"
      style={{ background: "rgba(34,197,94,.12)", color: "#4ade80", borderColor: "rgba(34,197,94,.35)" }}>
      ✓ {hit.category}
    </span>
  );
}

interface Row { id: number; type: "ip" | "cidr" | "asn"; value: string; category: string; name: string | null; owner: string | null; mode: "skip" | "downgrade"; expires_at: string | null; hits: number; expired: boolean }
interface Resp { items: Row[]; config: { id: string; type: string; value: string; category: string; name: string | null }[]; categories: string[] }
const TYPE_PT: Record<string, string> = { ip: "IP", cidr: tr("Faixa IP"), asn: "ASN" };
const MODE_PT: Record<string, string> = { skip: tr("Não gerar incidente"), downgrade: tr("Marcar e reduzir severidade") };

export function TrustedPage({ canEdit }: { canEdit: boolean }) {
  const analyst = useAnalyst() && canEdit;
  const toast = useKumoToastManager();
  const [n, setN] = useState(0);
  const { data, error, loading: ld } = useApi(() => api<Resp>("/api/trusted"), [n]);
  const [form, setForm] = useState({ value: "", category: "SD-WAN", name: "", owner: "", mode: "skip", expires_at: "" });
  const [csv, setCsv] = useState("");
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const done = () => { setN((x) => x + 1); refreshTrusted(); };
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true);
    try { await fn(); toast.add({ title: ok }); done(); } catch (e) { toast.add({ title: tr("Falha"), description: (e as Error).message }); } finally { setBusy(false); }
  };
  const send = (method: string, path: string, body?: unknown) => api(path, { method, headers: { "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined });
  const kind = (v: string) => (/^AS?\d+$/i.test(v.trim()) ? "asn" : v.includes("/") ? "cidr" : "ip");

  if (ld && !data) return <Loading />;
  if (error) return <ErrorBanner message={error} />;
  const rows = data!.items;
  const soon = rows.filter((r) => r.expires_at && !r.expired && Date.parse(r.expires_at) < Date.now() + 30 * 86400_000).length;
  return (
    <div className="flex flex-col gap-4">
      <div>
        <Text variant="heading" size="lg" as="h1">{tr("Inventário confiável (whitelist)")}</Text>
        <Text variant="secondary" size="sm">{tr("Origens da sua organização: SD-WAN, escritórios, VPN, scanners e monitoramento. Não geram incidente e aparecem com selo em todo o painel.")}</Text>
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <Kpi label={tr("Entradas ativas")} value={fmtN(rows.filter((r) => !r.expired).length + data!.config.length)} />
        <Kpi label={tr("IPs e faixas")} value={fmtN(rows.filter((r) => r.type !== "asn").length)} />
        <Kpi label="ASNs" value={fmtN(rows.filter((r) => r.type === "asn").length)} />
        <Kpi label={tr("Expiram em 30 dias")} value={fmtN(soon)} />
        <Kpi label={tr("Eventos de origens confiáveis (7 d)")} value={fmtN(rows.reduce((s, r) => s + r.hits, 0))} />
      </div>
      <Section title={tr("Entradas")} flush right={analyst ? <div className="flex gap-2">
        <Button size="sm" variant="secondary" onClick={() => setOpen((o) => !o)}>{tr("Importar CSV")}</Button>
        <Button size="sm" variant="secondary" onClick={() => { window.location.href = "/api/trusted.csv"; }}>{tr("Exportar")}</Button>
        <Button size="sm" variant="primary" onClick={() => setForm({ ...form, value: form.value || " " })}>{tr("+ Adicionar")}</Button></div> : undefined}>
        {analyst && form.value !== "" && (
          <div className="grid gap-3 border-b border-kumo-line p-4 sm:grid-cols-3">
            <Input label={tr("IP, faixa CIDR ou ASN")} value={form.value.trim() === "" ? "" : form.value} placeholder="203.0.113.0/28 · AS64500" onChange={(e) => setForm({ ...form, value: e.target.value || " " })} />
            <Select label={tr("Categoria")} value={form.category} onValueChange={(v) => setForm({ ...form, category: String(v) })} items={Object.fromEntries(data!.categories.map((c) => [c, c]))} />
            <Select label={tr("Ação ao casar")} value={form.mode} onValueChange={(v) => setForm({ ...form, mode: String(v) })} items={MODE_PT} />
            <Input label={tr("Nome")} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="SD-WAN Matriz SP" />
            <Input label={tr("Dono")} value={form.owner} onChange={(e) => setForm({ ...form, owner: e.target.value })} placeholder="Redes" />
            <Input label={tr("Validade (opcional)")} type="date" value={form.expires_at} onChange={(e) => setForm({ ...form, expires_at: e.target.value })} />
            <div className="flex gap-2 sm:col-span-3">
              <Button size="sm" variant="primary" loading={busy} disabled={!form.value.trim()}
                onClick={() => act(() => send("POST", "/api/trusted", { ...form, value: form.value.trim(), type: kind(form.value) }).then(() => setForm({ ...form, value: "", name: "", owner: "", expires_at: "" })), tr("Entrada adicionada"))}>{tr("Salvar")}</Button>
              <Button size="sm" variant="ghost" onClick={() => setForm({ ...form, value: "" })}>{tr("Cancelar")}</Button>
            </div>
          </div>
        )}
        {analyst && open && (
          <div className="flex flex-col gap-2 border-b border-kumo-line p-4">
            <textarea className="min-h-24 w-full rounded-md border border-kumo-line bg-transparent p-2 font-mono text-xs" aria-label="CSV" value={csv} onChange={(e) => setCsv(e.target.value)}
              placeholder={"valor,categoria,nome,dono,modo,validade\n203.0.113.0/28,SD-WAN,SD-WAN Matriz SP,Redes,skip,\nAS64500,Parceiro,Operadora,Redes,skip,"} />
            <div><Button size="sm" variant="primary" loading={busy} disabled={!csv.trim()} onClick={() => act(async () => { await send("POST", "/api/trusted/import", { text: csv }); setCsv(""); setOpen(false); }, tr("Importação concluída"))}>{tr("Importar")}</Button></div>
          </div>
        )}
        <DataTable<Row> rows={rows} search empty={tr("Nenhuma entrada cadastrada.")} cols={[
          { key: "value", label: tr("Valor"), render: (r) => <Mono>{r.value}</Mono> },
          { key: "type", label: tr("Tipo"), render: (r) => TYPE_PT[r.type] },
          { key: "category", label: tr("Categoria"), render: (r) => <TrustedBadge ip={r.type === "asn" ? null : r.value.split("/")[0]} asn={r.type === "asn" ? r.value : null} /> },
          { key: "name", label: tr("Nome / dono"), render: (r) => [r.name, r.owner].filter(Boolean).join(" · ") || "—" },
          { key: "hits", label: tr("Eventos 7 d"), num: true, render: (r) => fmtN(r.hits) },
          { key: "expires_at", label: tr("Validade"), render: (r) => (r.expired ? <Badge variant="red">{tr("expirada")}</Badge> : r.expires_at ? fmtDt(r.expires_at).split(",")[0] : tr("Sem validade")) },
          { key: "mode", label: tr("Ação ao casar"), render: (r) => MODE_PT[r.mode] },
          { key: "id", label: "", render: (r) => analyst ? <Button size="xs" variant="ghost" onClick={() => act(() => send("DELETE", `/api/trusted/${r.id}`), tr("Entrada removida"))}>{tr("Remover")}</Button> : null },
        ]} />
        {data!.config.length > 0 && (
          <div className="border-t border-kumo-line px-4 py-3"><Text size="xs" variant="secondary">{tr("Da configuração HUNT_ALLOWLIST (somente leitura aqui): {0}", [data!.config.map((c) => c.value).join(", ")])}</Text></div>
        )}
      </Section>
      {!analyst && <Banner variant="default" title={tr("Somente leitura")} description={tr("Só analistas com acesso a todas as zonas alteram o inventário.")} />}
    </div>
  );
}
