// Quadro kanban de incidentes: Novo, Em andamento e Resolvido. Arrastar muda o status (registrado na linha do tempo).

import { TrustedBadge } from "./Trusted";
import { useMemo, useState } from "react";
import { Badge, Button, Select, Text, useKumoToastManager } from "@cloudflare/kumo";
import { api, fmtN } from "./lib";
import { useAnalyst } from "./ui";
import { tr } from "./i18n";

export interface KCard {
  id: number; zone_name: string; kind: "ip" | "campaign"; title: string; severity: string; status: "new" | "active" | "resolved";
  classification: string | null; assigned_to: string | null; first_seen: string; last_seen: string; created_at?: string; updated_at?: string;
  events: number; ip_count: number; ips?: string[]; asn?: string | null; hosts: string[]; techniques: string | string[]; pb_done?: number;
}
type St = KCard["status"];
const COLS: { key: St; label: string }[] = [
  { key: "new", label: tr("Novo") }, { key: "active", label: tr("Em andamento") }, { key: "resolved", label: tr("Resolvido") },
];
const SEV_COLOR: Record<string, string> = { "Crítica": "#ef4444", "Alta": "#f97316", "Média": "#eab308", "Baixa": "#64748b" };
const SEV_VARIANT: Record<string, React.ComponentProps<typeof Badge>["variant"]> = { "Crítica": "red", "Alta": "orange", "Média": "warning", "Baixa": "neutral" };
const CLASS_PT: Record<string, string> = { true_positive: tr("Verdadeiro positivo"), false_positive: tr("Falso positivo"), informational: tr("Informativo") };
const techs = (t: string | string[]) => (Array.isArray(t) ? t : String(t || "").split(",").filter(Boolean));

function age(iso: string) {
  const m = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 60000));
  return m < 60 ? `${m} min` : m < 1440 ? `${Math.round(m / 60)} h` : `${Math.round(m / 1440)} d`;
}
const initials = (e: string | null) => (e ? e.split("@")[0].split(/[.\-_]/).map((x) => x[0]).join("").slice(0, 2).toUpperCase() : "—");

const patch = (id: number, body: Record<string, unknown>) =>
  api(`/api/incidents/${id}`, { method: "PATCH", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });

export function KanbanBoard({ rows, slaMinutes, onOpen, onChanged }: { rows: KCard[]; slaMinutes: number; onOpen: (id: number) => void; onChanged: () => void }) {
  const analyst = useAnalyst();
  const toast = useKumoToastManager();
  const [over, setOver] = useState<St | null>(null);
  const [drag, setDrag] = useState<number | null>(null);
  const [pending, setPending] = useState<{ id: number; title: string } | null>(null);
  const [cls, setCls] = useState("true_positive");
  const [busy, setBusy] = useState(false);

  // Resolvidos: só os dos últimos 7 dias, para o quadro não crescer sem fim.
  const week = Date.now() - 7 * 86400_000;
  const cols = useMemo(() => {
    const by: Record<St, KCard[]> = { new: [], active: [], resolved: [] };
    for (const r of rows) {
      if (r.status === "resolved" && Date.parse(r.updated_at || r.last_seen) < week) continue;
      by[r.status].push(r);
    }
    return by;
  }, [rows]); // eslint-disable-line react-hooks/exhaustive-deps

  const move = async (id: number, to: St) => {
    const c = rows.find((r) => r.id === id);
    if (!c || c.status === to || !analyst) return;
    if (to === "resolved") { setPending({ id, title: c.title }); setCls(c.classification || "true_positive"); return; }
    try { await patch(id, { status: to }); toast.add({ title: tr("Status atualizado") }); onChanged(); }
    catch (e) { toast.add({ title: tr("Falha ao mover"), description: (e as Error).message }); }
  };
  const resolve = async () => {
    if (!pending) return;
    setBusy(true);
    try { await patch(pending.id, { status: "resolved", classification: cls }); toast.add({ title: tr("Incidente resolvido") }); setPending(null); onChanged(); }
    catch (e) { toast.add({ title: tr("Falha ao resolver"), description: (e as Error).message }); }
    finally { setBusy(false); }
  };

  return (
    <div className="flex flex-col gap-3">
      {pending && (
        <div className="flex flex-wrap items-end gap-3 rounded-lg border border-kumo-line p-3">
          <div className="min-w-0 flex-1"><Text size="sm" bold>{tr("Resolver incidente #{0}", [pending.id])}</Text><Text size="xs" variant="secondary">{pending.title}</Text></div>
          <Select label={tr("Classificação")} className="w-52" value={cls} onValueChange={(v) => setCls(String(v))} items={CLASS_PT} />
          <Button size="sm" variant="primary" loading={busy} onClick={resolve}>{tr("Resolver")}</Button>
          <Button size="sm" variant="ghost" onClick={() => setPending(null)}>{tr("Cancelar")}</Button>
        </div>
      )}
      <div className="grid gap-3" style={{ gridTemplateColumns: "repeat(auto-fit,minmax(280px,1fr))" }}>
        {COLS.map((col) => (
          <div key={col.key} onDragOver={(e) => { if (analyst && drag) { e.preventDefault(); setOver(col.key); } }} onDragLeave={() => setOver((o) => (o === col.key ? null : o))}
            onDrop={(e) => { e.preventDefault(); setOver(null); if (drag) move(drag, col.key); setDrag(null); }}
            className="min-h-64 rounded-xl border p-2"
            style={{ borderColor: over === col.key ? "#f6821f" : undefined, borderStyle: over === col.key ? "dashed" : "solid", background: "color-mix(in srgb, currentColor 2%, transparent)" }}>
            <div className="mb-2 flex items-center justify-between px-1"><Text size="sm" bold>{col.label}</Text><Badge variant="neutral">{cols[col.key].length}</Badge></div>
            <div className="flex flex-col gap-2">
              {cols[col.key].length === 0 && <div className="px-1 py-3"><Text size="xs" variant="secondary">{tr("Nenhum incidente.")}</Text></div>}
              {cols[col.key].map((c) => {
                const created = c.created_at || c.first_seen;
                const breach = c.status === "new" && (c.severity === "Crítica" || c.severity === "Alta") && Date.now() - Date.parse(created) > slaMinutes * 60000;
                return (
                  <div key={c.id} draggable={analyst} onDragStart={() => setDrag(c.id)} onDragEnd={() => { setDrag(null); setOver(null); }}
                    onClick={() => onOpen(c.id)} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onOpen(c.id)}
                    className="cursor-pointer rounded-lg border border-kumo-line p-3 text-sm"
                    style={{ borderLeft: `4px solid ${SEV_COLOR[c.severity] || "#64748b"}`, opacity: c.status === "resolved" ? 0.8 : 1 }}>
                    <div className="flex items-center justify-between gap-2">
                      <span><Badge variant={SEV_VARIANT[c.severity] || "neutral"}>{tr(c.severity)}</Badge>{c.kind === "ip" && <TrustedBadge ip={c.ips?.[0]} />}</span>
                      {breach ? <span className="text-xs font-semibold text-red-400">⏱ {tr("{0} sem reconhecer", [age(created)])}</span> : <span className="text-xs text-kumo-subtle">{age(created)}</span>}
                    </div>
                    <div className="mt-1.5 font-semibold">{c.title}</div>
                    <div className="text-xs text-kumo-subtle">#{c.id} · {c.hosts.slice(0, 1).join(", ")} · {c.kind === "campaign" ? tr("{0} IPs", [c.ip_count]) : tr("por IP")} · {tr("{0} eventos", [fmtN(c.events)])}</div>
                    {c.status === "resolved" && c.classification && <div className="mt-1 text-xs text-kumo-subtle">{CLASS_PT[c.classification] || c.classification}</div>}
                    <div className="mt-2 flex items-center justify-between gap-2">
                      <span className="truncate text-xs text-kumo-subtle">{techs(c.techniques).join(" · ")}{c.pb_done ? ` · ${tr("playbook {0}", [c.pb_done])}` : ""}</span>
                      <span title={c.assigned_to || tr("sem responsável")} className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-kumo-line text-[11px]">{initials(c.assigned_to)}</span>
                    </div>
                    {analyst && (
                      <div className="mt-2" onClick={(e) => e.stopPropagation()}>
                        <Select aria-label={tr("Mover para")} size="xs" className="w-full" value={c.status} onValueChange={(v) => move(c.id, String(v) as St)}
                          items={{ new: tr("Novo"), active: tr("Em andamento"), resolved: tr("Resolvido") }} />
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </div>
      {!analyst && <Text size="xs" variant="secondary">{tr("Somente analistas movem cartões.")}</Text>}
    </div>
  );
}
