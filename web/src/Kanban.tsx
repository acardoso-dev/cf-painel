// Quadro kanban de incidentes: Novo, Em andamento e Resolvido. Arrastar muda o status (registrado na linha do tempo).

import { TrustedBadge } from "./Trusted";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Badge, Button, Select, Text, useKumoToastManager } from "@cloudflare/kumo";
import { api, fmtN, getMe } from "./lib";
import { FilterBar, type FilterField, type FilterSel } from "./filters";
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

/** Cor de fundo real atrás do cartão (para o cartão que acompanha o ponteiro não ficar transparente). */
function bgBehind(el: HTMLElement | null): string {
  for (let n: HTMLElement | null = el; n; n = n.parentElement) {
    const c = getComputedStyle(n).backgroundColor;
    if (!c || c === "transparent") continue;
    // O alpha vem como "rgba(r, g, b, a)" ou "color(... / a)"; sem alpha a cor é opaca.
    const m = /(?:,\s*|\/\s*)([\d.]+%?)\s*\)$/.exec(c);
    const a = m ? (m[1].endsWith("%") ? parseFloat(m[1]) / 100 : parseFloat(m[1])) : 1;
    if (a > 0.9) return c;
  }
  return "Canvas";
}
const reduced = () => typeof matchMedia === "function" && matchMedia("(prefers-reduced-motion: reduce)").matches;

function CardBody({ c, slaMinutes }: { c: KCard; slaMinutes: number }) {
  const created = c.created_at || c.first_seen;
  const breach = c.status === "new" && (c.severity === "Crítica" || c.severity === "Alta") && Date.now() - Date.parse(created) > slaMinutes * 60000;
  return (
    <>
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
    </>
  );
}

interface Ghost { card: KCard; x: number; y: number; w: number; h: number; offX: number; offY: number; bg: string }

export function KanbanBoard({ rows, slaMinutes, onOpen, onChanged }: { rows: KCard[]; slaMinutes: number; onOpen: (id: number) => void; onChanged: () => void }) {
  const analyst = useAnalyst();
  const toast = useKumoToastManager();
  const [over, setOver] = useState<St | null>(null);
  const [ghost, setGhost] = useState<Ghost | null>(null);
  const [override, setOverride] = useState<Record<number, St>>({});
  const [pending, setPending] = useState<{ id: number; title: string } | null>(null);
  const [cls, setCls] = useState("true_positive");
  const [busy, setBusy] = useState(false);
  const [fsel, setFsel] = useState<FilterSel>({});

  const cardEls = useRef(new Map<number, HTMLElement>());
  const prevRects = useRef(new Map<number, DOMRect>());
  const flyFrom = useRef<{ id: number; rect: { left: number; top: number; width: number } } | null>(null);
  const suppressClick = useRef(false);
  const stop = useRef<(() => void) | null>(null);

  // A visão do servidor chegou: a troca otimista deixa de ser necessária.
  useEffect(() => { setOverride({}); }, [rows]);
  useEffect(() => () => { stop.current?.(); }, []);

  // Resolvidos: só os dos últimos 7 dias, para o quadro não crescer sem fim.
  const week = Date.now() - 7 * 86400_000;
  const cols = useMemo(() => {
    const by: Record<St, KCard[]> = { new: [], active: [], resolved: [] };
    for (const r0 of rows) {
      if (fsel.severity?.length && !fsel.severity.includes(r0.severity)) continue;
      if (fsel.assignee?.length && !fsel.assignee.includes(r0.assigned_to || "—")) continue;
      if (fsel.kind?.length && !fsel.kind.includes(r0.kind)) continue;
      const r = override[r0.id] ? { ...r0, status: override[r0.id] } : r0;
      if (r.status === "resolved" && Date.parse(r.updated_at || r.last_seen) < week) continue;
      by[r.status].push(r);
    }
    return by;
  }, [rows, override, fsel]); // eslint-disable-line react-hooks/exhaustive-deps
  const signature = COLS.map((c) => cols[c.key].map((x) => x.id).join(",")).join("|");

  // FLIP: cada cartão desliza da posição antiga para a nova (o cartão solto parte de onde o ponteiro o deixou).
  useLayoutEffect(() => {
    const next = new Map<number, DOMRect>();
    const fly = flyFrom.current; flyFrom.current = null;
    cardEls.current.forEach((el, id) => {
      const r = el.getBoundingClientRect();
      next.set(id, r);
      if (reduced()) return;
      const from = fly && fly.id === id ? fly.rect : prevRects.current.get(id);
      if (!from) return;
      const dx = from.left - r.left, dy = from.top - r.top;
      if (Math.abs(dx) < 1 && Math.abs(dy) < 1) return;
      el.animate([{ transform: `translate(${dx}px, ${dy}px) scale(${fly && fly.id === id ? 1.02 : 1})`, zIndex: 5 }, { transform: "none", zIndex: 5 }],
        { duration: 260, easing: "cubic-bezier(.2,.8,.2,1)" });
    });
    prevRects.current = next;
  }, [signature]);

  const patchTo = async (id: number, to: St, body: Record<string, unknown>, ok: string) => {
    setOverride((o) => ({ ...o, [id]: to })); // o cartão muda de coluna na hora
    try { await patch(id, body); toast.add({ title: ok }); onChanged(); }
    catch (e) { setOverride((o) => { const n = { ...o }; delete n[id]; return n; }); toast.add({ title: tr("Falha ao mover"), description: (e as Error).message }); }
  };
  const move = (id: number, to: St) => {
    const c = rows.find((r) => r.id === id);
    if (!c || (override[id] ?? c.status) === to || !analyst) return;
    if (to === "resolved") { setPending({ id, title: c.title }); setCls(c.classification || "true_positive"); return; }
    patchTo(id, to, { status: to }, tr("Status atualizado"));
  };
  const resolve = async () => {
    if (!pending) return;
    setBusy(true);
    setOverride((o) => ({ ...o, [pending.id]: "resolved" }));
    try { await patch(pending.id, { status: "resolved", classification: cls }); toast.add({ title: tr("Incidente resolvido") }); setPending(null); onChanged(); }
    catch (e) { setOverride((o) => { const n = { ...o }; delete n[pending.id]; return n; }); toast.add({ title: tr("Falha ao resolver"), description: (e as Error).message }); }
    finally { setBusy(false); }
  };

  const colAt = (x: number, y: number): St | null => {
    for (const el of document.elementsFromPoint(x, y)) { const k = (el as HTMLElement).dataset?.col as St | undefined; if (k) return k; }
    return null;
  };

  // Arrastar com o ponteiro: o cartão acompanha o mouse, a coluna de destino acende e ao soltar ele desliza para o lugar.
  const onPointerDown = (e: React.PointerEvent<HTMLElement>, c: KCard) => {
    if (!analyst || e.button !== 0 || e.pointerType === "touch" || (e.target as HTMLElement).closest("[data-nodrag]")) return;
    const el = e.currentTarget, rect = el.getBoundingClientRect();
    const sx = e.clientX, sy = e.clientY, offX = sx - rect.left, offY = sy - rect.top;
    const bg = bgBehind(el.parentElement);
    let started = false, target: St | null = null;
    const move_ = (ev: PointerEvent) => {
      if (!started) {
        if (Math.hypot(ev.clientX - sx, ev.clientY - sy) < 6) return;
        started = true;
        document.body.style.userSelect = "none"; document.body.style.cursor = "grabbing";
      }
      target = colAt(ev.clientX, ev.clientY);
      setOver(target);
      setGhost({ card: c, x: ev.clientX - offX, y: ev.clientY - offY, w: rect.width, h: rect.height, offX, offY, bg });
    };
    const end = (ev: PointerEvent | null, cancel: boolean) => {
      window.removeEventListener("pointermove", move_); window.removeEventListener("pointerup", up); window.removeEventListener("keydown", key);
      stop.current = null;
      document.body.style.userSelect = ""; document.body.style.cursor = "";
      setOver(null);
      if (!started) return;
      suppressClick.current = true; setTimeout(() => { suppressClick.current = false; }, 0);
      const drop = { left: (ev?.clientX ?? sx) - offX, top: (ev?.clientY ?? sy) - offY, width: rect.width };
      setGhost(null);
      const from = override[c.id] ?? c.status;
      if (cancel || !target || target === from) { flyFrom.current = { id: c.id, rect: drop }; requestAnimationFrame(() => flyBack(c.id, drop)); return; }
      if (target === "resolved") { requestAnimationFrame(() => flyBack(c.id, drop)); move(c.id, target); return; }
      flyFrom.current = { id: c.id, rect: drop };
      move(c.id, target);
    };
    const up = (ev: PointerEvent) => end(ev, false);
    const key = (ev: KeyboardEvent) => { if (ev.key === "Escape") end(null, true); };
    window.addEventListener("pointermove", move_); window.addEventListener("pointerup", up); window.addEventListener("keydown", key);
    stop.current = () => end(null, true);
  };
  // Sem mudança de coluna: o cartão volta suavemente ao lugar de origem.
  const flyBack = (id: number, from: { left: number; top: number; width: number }) => {
    flyFrom.current = null;
    const el = cardEls.current.get(id);
    if (!el || reduced()) return;
    const r = el.getBoundingClientRect();
    el.animate([{ transform: `translate(${from.left - r.left}px, ${from.top - r.top}px) scale(1.02)` }, { transform: "none" }], { duration: 240, easing: "cubic-bezier(.2,.8,.2,1)" });
  };

  const count = (f: (r: KCard) => string) => { const m = new Map<string, number>(); rows.forEach((r) => m.set(f(r), (m.get(f(r)) || 0) + 1)); return [...m.entries()].map(([value, n]) => ({ value, n })); };
  const fields: FilterField[] = [
    { key: "severity", label: tr("Severidade"), options: ["Crítica", "Alta", "Média", "Baixa"].map((value) => ({ value, label: tr(value), n: rows.filter((r) => r.severity === value).length })) },
    { key: "assignee", label: tr("Responsável"), options: count((r) => r.assigned_to || "—").sort((a, b) => b.n - a.n) },
    { key: "kind", label: tr("Tipo"), options: [{ value: "ip", label: tr("por IP") }, { value: "campaign", label: tr("Campanha") }] },
  ];
  const mine = getMe()?.email;
  const take = async (id: number) => {
    if (!mine) return;
    try { await patch(id, { assigned_to: mine }); toast.add({ title: tr("Incidente atribuído a você") }); onChanged(); }
    catch (e) { toast.add({ title: tr("Não foi possível atribuir"), description: (e as Error).message }); }
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <FilterBar fields={fields} value={fsel} onChange={setFsel} />
        {mine && <Button size="xs" variant={fsel.assignee?.includes(mine) ? "primary" : "ghost"}
          onClick={() => setFsel(fsel.assignee?.includes(mine) ? { ...fsel, assignee: [] } : { ...fsel, assignee: [mine] })}>{tr("Meus incidentes")}</Button>}
      </div>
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
          <div key={col.key} data-col={col.key} className="min-h-64 rounded-xl border p-2"
            style={{ borderColor: over === col.key ? "#f6821f" : undefined, borderStyle: over === col.key ? "dashed" : "solid",
              background: over === col.key ? "color-mix(in srgb, #f6821f 8%, transparent)" : "color-mix(in srgb, currentColor 2%, transparent)", transition: "background .15s, border-color .15s" }}>
            <div className="mb-2 flex items-center justify-between px-1"><Text size="sm" bold>{col.label}</Text><Badge variant="neutral">{cols[col.key].length}</Badge></div>
            <div className="flex flex-col gap-2">
              {cols[col.key].length === 0 && <div className="px-1 py-3"><Text size="xs" variant="secondary">{tr("Nenhum incidente.")}</Text></div>}
              {cols[col.key].map((c) => {
                const dragging = ghost?.card.id === c.id;
                return (
                  <div key={c.id} ref={(el) => { if (el) cardEls.current.set(c.id, el); else cardEls.current.delete(c.id); }}
                    onPointerDown={(e) => onPointerDown(e, c)}
                    onClick={() => { if (!suppressClick.current) onOpen(c.id); }} role="button" tabIndex={0} onKeyDown={(e) => e.key === "Enter" && onOpen(c.id)}
                    className="rounded-lg border border-kumo-line p-3 text-sm select-none"
                    style={{ borderLeft: `4px solid ${SEV_COLOR[c.severity] || "#64748b"}`, cursor: analyst ? "grab" : "pointer", touchAction: "pan-y",
                      opacity: dragging ? 0.35 : c.status === "resolved" ? 0.8 : 1, borderStyle: dragging ? "dashed" : undefined, transition: "opacity .15s" }}>
                    <CardBody c={c} slaMinutes={slaMinutes} />
                    {analyst && (
                      <div className="mt-2 flex items-center gap-2" data-nodrag onClick={(e) => e.stopPropagation()}>
                        {!c.assigned_to && mine && c.status !== "resolved" && <Button size="xs" variant="secondary" onClick={() => take(c.id)}>{tr("Assumir")}</Button>}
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
      {ghost && (
        <div aria-hidden className="rounded-lg border border-kumo-line p-3 text-sm"
          style={{ position: "fixed", left: ghost.x, top: ghost.y, width: ghost.w, zIndex: 60, pointerEvents: "none", background: ghost.bg, cursor: "grabbing",
            borderLeft: `4px solid ${SEV_COLOR[ghost.card.severity] || "#64748b"}`, transform: "rotate(2deg) scale(1.03)", boxShadow: "0 16px 32px rgba(0,0,0,.35)" }}>
          <CardBody c={ghost.card} slaMinutes={slaMinutes} />
        </div>
      )}
      {analyst ? <Text size="xs" variant="secondary">{tr("Arraste os cartões entre as colunas para mudar o status (Esc cancela). Clique para abrir.")}</Text> : <Text size="xs" variant="secondary">{tr("Somente analistas movem cartões.")}</Text>}
    </div>
  );
}
