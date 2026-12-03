// Grafo de relacionamento (estilo Microsoft Defender): ASN → IP atacante → evento (ação + regra) → alvo (host/path).
// Layout em colunas, determinístico, com zoom, arrasto, destaque por vizinhança e painel de detalhe.

import { useEffect, useMemo, useRef, useState } from "react";
import { Button, Input, Select, Text } from "@cloudflare/kumo";
import { ArrowsInIcon, ArrowsOutIcon, CornersOutIcon, MagnifyingGlassIcon, MagnifyingGlassMinusIcon, MagnifyingGlassPlusIcon, MinusSquareIcon, PlusSquareIcon, XIcon } from "@phosphor-icons/react";
import { actionClass, api, fmtN, qs } from "./lib";
import { actionColor } from "./charts";
import { ErrorBanner, Loading, Mono, useApi } from "./ui";
import { tr } from "./i18n";

type Kind = "asn" | "ip" | "event" | "path";
interface GNode { id: string; kind: Kind; label: string; sub?: string; n: number; blocked: number; suspicious: number; country?: string }
interface GLink { source: string; target: string; n: number }
interface GraphData { hours: number; truncated: boolean; totals: { ips: number; events: number }; nodes: GNode[]; links: GLink[] }

const COLS: Kind[] = ["asn", "ip", "event", "path"];
const COL_LABEL: Record<Kind, string> = { asn: tr("Origem (ASN)"), ip: tr("Atacante (IP)"), event: tr("Evento (ação · regra)"), path: tr("Alvo (host e caminho)") };
const NODE_W = 220, NODE_H = 36, GAP_Y = 14, COL_GAP = 120;
const COL_X = (i: number) => i * (NODE_W + COL_GAP);

interface Placed extends GNode { x: number; y: number }

function layout(data: { nodes: GNode[]; links: GLink[] }): { nodes: Map<string, Placed>; height: number } {
  const byKind: Record<Kind, GNode[]> = { asn: [], ip: [], event: [], path: [] };
  data.nodes.forEach((n) => byKind[n.kind].push(n));
  const nb = new Map<string, string[]>();
  data.links.forEach((l) => { (nb.get(l.source) ?? nb.set(l.source, []).get(l.source)!).push(l.target); (nb.get(l.target) ?? nb.set(l.target, []).get(l.target)!).push(l.source); });
  const order = new Map<string, number>();
  byKind.ip.sort((a, b) => b.n - a.n).forEach((n, i) => order.set(n.id, i));
  const bary = (n: GNode) => { const xs = (nb.get(n.id) ?? []).map((id) => order.get(id)).filter((v): v is number => v !== undefined); return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 1e6; };
  for (const k of ["asn", "event", "path"] as Kind[]) {
    byKind[k].sort((a, b) => bary(a) - bary(b) || b.n - a.n).forEach((n, i) => order.set(n.id, i));
  }
  // segunda passada: reposiciona IPs pelo baricentro dos vizinhos já ordenados (menos cruzamentos)
  byKind.ip.sort((a, b) => bary(a) - bary(b) || b.n - a.n).forEach((n, i) => order.set(n.id, i));
  const placed = new Map<string, Placed>();
  let height = 0;
  COLS.forEach((k, ci) => {
    byKind[k].forEach((n, i) => placed.set(n.id, { ...n, x: COL_X(ci), y: 40 + i * (NODE_H + GAP_Y) }));
    height = Math.max(height, 40 + byKind[k].length * (NODE_H + GAP_Y));
  });
  return { nodes: placed, height: height + 20 };
}

const KIND_COLOR = (k: Kind, n: GNode, dark: boolean) => {
  if (k === "event") return actionColor(actionClass(n.label.split(" ")[0]), dark);
  if (k === "asn") return dark ? "#a78bfa" : "#7c3aed";
  if (k === "ip") return n.suspicious > 0 ? (dark ? "#f87171" : "#dc2626") : (dark ? "#60a5fa" : "#2563eb");
  return dark ? "#2dd4bf" : "#0d9488";
};
const GLYPH: Record<Kind, string> = { asn: "AS", ip: "IP", event: "EV", path: "/" };

export function AttackGraph({ zoneId, hours, dark, onInvestigate }: { zoneId: string; hours: number; dark: boolean; onInvestigate: (ip: string) => void }) {
  const [ip, setIp] = useState(""); const [asn, setAsn] = useState("");
  const [dIp, setDIp] = useState(""); const [dAsn, setDAsn] = useState("");
  const [ips, setIps] = useState("15"); const [min, setMin] = useState("1");
  const { data, error, loading } = useApi(() => api<GraphData>(`/api/zones/${zoneId}/graph${qs({ hours, ip: ip || undefined, asn: asn || undefined, ips, min })}`), [zoneId, hours, ip, asn, ips, min]);

  // Expansão: começa tudo recolhido (só as origens); clicar em um nó mostra seus filhos (ASN → IP → evento → alvo).
  const info = useMemo(() => {
    const kids = new Map<string, string[]>(), parents = new Map<string, string[]>(), kindOf = new Map<string, Kind>();
    data?.nodes.forEach((n) => kindOf.set(n.id, n.kind));
    data?.links.forEach((l) => {
      (kids.get(l.source) ?? kids.set(l.source, []).get(l.source)!).push(l.target);
      (parents.get(l.target) ?? parents.set(l.target, []).get(l.target)!).push(l.source);
    });
    const all = new Map((data?.nodes ?? []).map((n) => [n.id, n] as const));
    return { kids, parents, kindOf, all };
  }, [data]);
  const [exp, setExp] = useState<{ d: GraphData | null; s: Set<string> }>({ d: null, s: new Set() });
  // Com foco em um IP/ASN o resultado já é pequeno: abre tudo.
  const storeKey = `graph-exp:${zoneId}`;
  const expanded = useMemo(() => {
    if (exp.d === data) return exp.s;
    if (ip || asn) return new Set<string>(info.kids.keys());
    // Lembra o que o usuário tinha aberto nesta zona (só ids que ainda existem no resultado atual).
    try {
      const saved: string[] = JSON.parse(sessionStorage.getItem(storeKey) || "[]");
      return new Set(saved.filter((id) => info.kids.has(id)));
    } catch { return new Set<string>(); }
  }, [exp, data, info, ip, asn, storeKey]);
  const setExpanded = (s: Set<string>) => {
    setExp({ d: data ?? null, s });
    try { sessionStorage.setItem(storeKey, JSON.stringify([...s])); } catch { /* storage indisponível: só não lembra */ }
  };
  // O IP mais perigoso (mais sinais de ataque; desempate por volume): abre a cadeia inteira dele.
  const worst = useMemo(() => [...info.all.values()].filter((n) => n.kind === "ip").sort((a, b) => b.suspicious - a.suspicious || b.n - a.n)[0], [info]);
  const openWorst = () => {
    if (!worst) return;
    const n = new Set<string>(), up = [worst.id], down = [worst.id];
    while (up.length) for (const p of info.parents.get(up.pop()!) ?? []) if (!n.has(p)) { n.add(p); up.push(p); }
    while (down.length) { const c = down.pop()!; if (info.kids.has(c) && !n.has(c)) { n.add(c); down.push(...(info.kids.get(c) ?? [])); } }
    fitNext.current = true; setExpanded(n); setSel(worst.id);
  };
  const toggle = (id: string) => { const n = new Set(expanded); if (n.has(id)) n.delete(id); else n.add(id); setExpanded(n); };
  const reveal = (id: string) => { // abre todos os ancestrais para o nó ficar visível
    const n = new Set(expanded), q = [id];
    while (q.length) for (const p of info.parents.get(q.pop()!) ?? []) if (!n.has(p)) { n.add(p); q.push(p); }
    setExpanded(n);
  };
  const vis = useMemo(() => {
    if (!data) return null;
    const ids = new Set<string>(data.nodes.filter((n) => !info.parents.has(n.id)).map((n) => n.id));
    for (let i = 0; i < COLS.length - 1; i++) {
      for (const l of data.links) if (info.kindOf.get(l.source) === COLS[i] && ids.has(l.source) && expanded.has(l.source)) ids.add(l.target);
    }
    return {
      nodes: data.nodes.filter((n) => ids.has(n.id)),
      links: data.links.filter((l) => ids.has(l.source) && expanded.has(l.source) && ids.has(l.target)),
    };
  }, [data, info, expanded]);
  const lay = useMemo(() => (vis ? layout(vis) : null), [vis]);
  const [sel, setSel] = useState<string | null>(null);
  const [hover, setHover] = useState<string | null>(null);
  const [view, setView] = useState({ k: 1, x: 20, y: 0 });
  const box = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null);
  const [full, setFull] = useState(false);

  const fit = () => {
    if (!lay || !box.current) return;
    const w = box.current.clientWidth, h = box.current.clientHeight;
    const gw = COL_X(3) + NODE_W + 40;
    const k = Math.min(1, w / gw, h / lay.height);
    setView({ k, x: Math.max(10, (w - gw * k) / 2), y: 4 });
  };
  const fitFor = useRef<GraphData | null>(null), fitNext = useRef(false);
  useEffect(() => {
    if (lay && (fitFor.current !== data || fitNext.current)) { fitFor.current = data ?? null; fitNext.current = false; fit(); }
  }, [lay, data]);
  useEffect(() => { const f = () => setFull(!!document.fullscreenElement); document.addEventListener("fullscreenchange", f); return () => document.removeEventListener("fullscreenchange", f); }, []);
  useEffect(() => { setSel(null); }, [data]);

  const focus = hover ?? sel;
  const lit = useMemo(() => {
    if (!focus || !vis) return null;
    // vizinhança completa na cadeia (só o que está visível): percorre para os dois lados
    const seen = new Set<string>([focus]);
    const walk = (start: string, dir: "up" | "down") => {
      const q = [start];
      while (q.length) {
        const cur = q.pop()!;
        for (const l of vis.links) {
          const nxt = dir === "down" ? (l.source === cur ? l.target : null) : (l.target === cur ? l.source : null);
          if (nxt && !seen.has(nxt)) { seen.add(nxt); q.push(nxt); }
        }
      }
    };
    walk(focus, "down"); walk(focus, "up");
    return seen;
  }, [focus, vis]);

  const maxN = Math.max(1, ...(data?.links.map((l) => l.n) ?? [1]));
  const selNode = sel ? info.all.get(sel) ?? null : null;
  const related = selNode ? [...(info.kids.get(selNode.id) ?? []), ...(info.parents.get(selNode.id) ?? [])].map((id) => info.all.get(id)!).filter(Boolean).sort((a, b) => b.n - a.n) : [];
  const expandable = (info.kids.size > 0);
  const allExpanded = expandable && [...info.kids.keys()].every((k) => expanded.has(k));

  // Zoom em torno de um ponto da tela (px,py): mantém esse ponto fixo no grafo enquanto a escala muda.
  const zoomAt = (px: number, py: number, factor: number) => {
    setView((v) => {
      const k = Math.min(3, Math.max(0.2, v.k * factor));
      return { k, x: px - ((px - v.x) / v.k) * k, y: py - ((py - v.y) / v.k) * k };
    });
  };
  const onWheel = (e: React.WheelEvent) => {
    const r = box.current!.getBoundingClientRect();
    zoomAt(e.clientX - r.left, e.clientY - r.top, e.deltaY < 0 ? 1.12 : 1 / 1.12);
  };
  // Botões +/- (sem precisar do scroll do mouse, útil em trackpad/touch): zoom centrado na área visível.
  const zoomButton = (factor: number) => {
    const r = box.current?.getBoundingClientRect();
    zoomAt(r ? r.width / 2 : 0, r ? r.height / 2 : 0, factor);
  };

  const line = (l: GLink) => {
    const a = lay!.nodes.get(l.source)!, b = lay!.nodes.get(l.target)!;
    const x1 = a.x + NODE_W, y1 = a.y + NODE_H / 2, x2 = b.x, y2 = b.y + NODE_H / 2, dx = (x2 - x1) / 2;
    return `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`;
  };

  return (
    <div className="flex flex-col gap-3">
      <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); setIp(dIp.trim()); setAsn(dAsn.trim().replace(/^AS/i, "")); }}>
        <div className="w-56"><Input size="sm" className="w-full" aria-label={tr("Filtrar por IP")} placeholder={tr("Focar em um IP")} value={dIp} onChange={(e) => setDIp(e.target.value)} /></div>
        <div className="w-44"><Input size="sm" className="w-full" aria-label={tr("Filtrar por ASN")} placeholder={tr("Focar em um ASN")} value={dAsn} onChange={(e) => setDAsn(e.target.value)} /></div>
        <Select aria-label={tr("Quantidade de IPs")} className="w-40" value={ips} onValueChange={(v) => v && setIps(v)} items={{ "8": "Top 8 IPs", "15": "Top 15 IPs", "25": "Top 25 IPs", "40": "Top 40 IPs" }} />
        <Select aria-label={tr("Mínimo de eventos")} className="w-44" value={min} onValueChange={(v) => v && setMin(v)} items={{ "1": tr("Todos os IPs"), "5": tr("≥ 5 eventos"), "20": tr("≥ 20 eventos"), "100": tr("≥ 100 eventos") }} />
        <Button type="submit" size="sm" variant="primary" icon={<MagnifyingGlassIcon />}>{tr("Aplicar")}</Button>
        {(ip || asn) && <Button type="button" size="sm" variant="ghost" icon={<XIcon />} onClick={() => { setIp(""); setAsn(""); setDIp(""); setDAsn(""); }}>{tr("Limpar")}</Button>}
        <div className="ml-auto flex items-center gap-1">
          <Button size="sm" variant="secondary" disabled={!worst} onClick={openWorst}>{tr("Abrir o mais perigoso")}</Button>
          <Button size="sm" variant="secondary" icon={<PlusSquareIcon />} disabled={!expandable || allExpanded}
            onClick={() => { fitNext.current = true; setExpanded(new Set(info.kids.keys())); }}>{tr("Expandir tudo")}</Button>
          <Button size="sm" variant="secondary" icon={<MinusSquareIcon />} disabled={expanded.size === 0}
            onClick={() => { fitNext.current = true; setExpanded(new Set()); }}>{tr("Recolher tudo")}</Button>
          <Button size="sm" variant="secondary" icon={<MagnifyingGlassMinusIcon />} aria-label={tr("Diminuir zoom")} onClick={() => zoomButton(1 / 1.3)} />
          <Button size="sm" variant="secondary" icon={<MagnifyingGlassPlusIcon />} aria-label={tr("Aumentar zoom")} onClick={() => zoomButton(1.3)} />
          <Button size="sm" variant="secondary" icon={<CornersOutIcon />} onClick={fit}>{tr("Ajustar")}</Button>
          <Button size="sm" variant="secondary" icon={full ? <ArrowsInIcon /> : <ArrowsOutIcon />}
            onClick={() => (document.fullscreenElement ? document.exitFullscreen() : document.getElementById("attack-graph")?.requestFullscreen())}>
            {full ? tr("Sair da tela cheia") : "Tela cheia"}
          </Button>
        </div>
      </form>

      <div id="attack-graph" className="flex flex-col gap-2 bg-kumo-base">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          {data && <Text variant="secondary" size="sm">{fmtN(data.totals.ips)} {tr("IPs ·")} {fmtN(data.totals.events)} {tr("eventos ·")} {vis?.nodes.length ?? 0}/{data.nodes.length} {tr("nós")}</Text>}
          {(["asn", "ip", "event", "path"] as Kind[]).map((k) => (
            <span key={k} className="flex items-center gap-1.5 text-xs text-kumo-subtle">
              <span className="inline-block size-2.5 rounded-sm" style={{ background: KIND_COLOR(k, { id: "", kind: k, label: tr("block"), n: 0, blocked: 0, suspicious: 0 }, dark) }} />{COL_LABEL[k]}
            </span>
          ))}
          <span className="flex items-center gap-1.5 text-xs text-kumo-subtle"><span className="inline-block size-2.5 rounded-sm" style={{ background: dark ? "#f87171" : "#dc2626" }} />{tr("IP com sinais de ataque")}</span>
          {data?.truncated && <Text variant="secondary" size="xs">{tr("Resultado truncado: reduza o número de IPs.")}</Text>}
        </div>
        <div className="flex min-h-[520px] gap-3" style={{ height: full ? "calc(100vh - 80px)" : "calc(100vh - 310px)" }}>
          <div ref={box} className="relative min-w-0 flex-1 cursor-grab overflow-hidden rounded-lg border border-kumo-line bg-kumo-tint active:cursor-grabbing"
            onWheel={onWheel}
            onPointerDown={(e) => { if ((e.target as Element).closest("[data-node]")) return; drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y }; (e.currentTarget as HTMLElement).setPointerCapture(e.pointerId); }}
            onPointerMove={(e) => { if (drag.current) setView((v) => ({ ...v, x: drag.current!.vx + e.clientX - drag.current!.x, y: drag.current!.vy + e.clientY - drag.current!.y })); }}
            onPointerUp={() => { drag.current = null; }}
            onClick={(e) => { if (!(e.target as Element).closest("[data-node]")) setSel(null); }}>
            {loading && !data ? <Loading /> : error ? <div className="p-4"><ErrorBanner message={error} /></div> : !lay || !data || data.nodes.length === 0 ? (
              <div className="flex h-full items-center justify-center"><Text variant="secondary">{tr("Nenhum evento para montar o grafo neste período e filtro.")}</Text></div>
            ) : (
              <svg className="size-full select-none" role="img" aria-label={tr("Grafo de relacionamento entre ASN, IP, evento e alvo")}>
                <style>{"@keyframes graph-flow { to { stroke-dashoffset: -24; } }"}</style>
                <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
                  {COLS.map((k, i) => <text key={k} x={COL_X(i)} y={18} className="text-kumo-subtle" fill="currentColor" fontSize={12} fontWeight={600}>{COL_LABEL[k]}</text>)}
                  {vis!.links.map((l) => {
                    const on = !lit || (lit.has(l.source) && lit.has(l.target));
                    const d = line(l);
                    const w = 1 + (l.n / maxN) * 7;
                    return (
                      <g key={`${l.source}>${l.target}`}>
                        <path d={d} fill="none" stroke={dark ? "#94a3b8" : "#64748b"} strokeWidth={w} strokeOpacity={on ? (lit ? 0.75 : 0.32) : 0.05} />
                        {/* linha pontilhada "escoando" por cima, mesma espessura/opacidade de base — dá a sensação de tráfego fluindo pela ligação */}
                        {on && <path d={d} fill="none" stroke={dark ? "#e2e8f0" : "#1e293b"} strokeWidth={Math.min(w, 2.5)} strokeOpacity={lit ? 0.8 : 0.45}
                          strokeDasharray="2 10" strokeLinecap="round" style={{ animation: `graph-flow ${lit ? 1 : 1.8}s linear infinite` }} />}
                      </g>
                    );
                  })}
                  {[...lay.nodes.values()].map((n) => {
                    const on = !lit || lit.has(n.id); const c = KIND_COLOR(n.kind, n, dark); const isSel = sel === n.id;
                    const kc = info.kids.get(n.id)?.length ?? 0, open = expanded.has(n.id);
                    return (
                      <g key={n.id} data-node transform={`translate(${n.x},${n.y})`} opacity={on ? 1 : 0.22} className="cursor-pointer"
                        onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)} onClick={(e) => { e.stopPropagation(); setSel(n.id); if (kc > 0) toggle(n.id); }}>
                        <rect width={NODE_W} height={NODE_H} rx={8} className="text-kumo-base" fill="currentColor" stroke={c} strokeWidth={isSel ? 2.5 : 1.2} />
                        <rect width={34} height={NODE_H} rx={8} fill={c} opacity={0.9} />
                        <text x={17} y={NODE_H / 2 + 4} textAnchor="middle" fontSize={11} fontWeight={700} fill="#fff">{GLYPH[n.kind]}</text>
                        <text x={42} y={14} fontSize={11.5} fontWeight={600} className="text-kumo-default" fill="currentColor">{n.label.length > 24 ? n.label.slice(0, 23) + "…" : n.label}</text>
                        <text x={42} y={28} fontSize={10} className="text-kumo-subtle" fill="currentColor">{(n.sub ?? "").slice(0, 22)}{n.sub && n.sub.length > 22 ? "…" : ""}</text>
                        <text x={NODE_W - (kc > 0 ? 34 : 8)} y={NODE_H / 2 + 4} textAnchor="end" fontSize={11} fontWeight={600} className="text-kumo-default" fill="currentColor">{fmtN(n.n)}</text>
                        {kc > 0 && (
                          <g>
                            <title>{open ? tr("Recolher") : tr("Expandir")}</title>
                            <rect x={NODE_W - 30} y={NODE_H / 2 - 9} width={26} height={18} rx={9} fill={open ? "none" : c} stroke={c} strokeWidth={1.2} />
                            <text x={NODE_W - 17} y={NODE_H / 2 + 4} textAnchor="middle" fontSize={10} fontWeight={700} fill={open ? c : "#fff"}>{open ? "−" : "+"}{kc}</text>
                          </g>
                        )}
                      </g>
                    );
                  })}
                </g>
              </svg>
            )}
            <div className="pointer-events-none absolute bottom-2 left-3 text-[11px] text-kumo-subtle">{tr("Clique em um nó: expandir/recolher e ver detalhes · roda do mouse: zoom · arraste o fundo: mover")}</div>
            <div className="absolute bottom-2 right-3 flex flex-col overflow-hidden rounded-md border border-kumo-line bg-kumo-base shadow-sm">
              <button type="button" aria-label={tr("Aumentar zoom")} className="flex size-7 items-center justify-center text-kumo-default hover:bg-kumo-tint" onClick={() => zoomButton(1.3)}>+</button>
              <div className="h-px bg-kumo-line" />
              <button type="button" aria-label={tr("Diminuir zoom")} className="flex size-7 items-center justify-center text-kumo-default hover:bg-kumo-tint" onClick={() => zoomButton(1 / 1.3)}>−</button>
            </div>
          </div>

          <aside className="hidden w-80 shrink-0 flex-col gap-3 overflow-y-auto rounded-lg border border-kumo-line bg-kumo-base p-4 lg:flex">
            {!selNode ? (
              <>
                <Text bold>{tr("Como ler")}</Text>
                <Text variant="secondary" size="sm">{tr("Cada linha liga quem ataca (ASN → IP) ao que aconteceu (ação e regra) e ao que foi alvo (host e caminho). A espessura mostra o volume.")}</Text>
                <Text variant="secondary" size="sm">{tr("Caminhos com vários IPs diferentes indicam alvo comum (superfície explorada). Um IP ligado a muitos caminhos indica varredura.")}</Text>
              </>
            ) : (
              <>
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0"><Text variant="secondary" size="xs">{COL_LABEL[selNode.kind]}</Text><div className="break-all font-semibold">{selNode.label}</div>{selNode.sub && <Text variant="secondary" size="sm">{selNode.sub}</Text>}</div>
                  <Button size="xs" variant="ghost" icon={<XIcon />} aria-label={tr("Fechar detalhe")} onClick={() => setSel(null)} />
                </div>
                <div className="grid grid-cols-3 gap-2 text-center">
                  <div className="rounded-md bg-kumo-tint p-2"><div className="text-lg font-semibold tabular-nums">{fmtN(selNode.n)}</div><Text variant="secondary" size="xs">{tr("eventos")}</Text></div>
                  <div className="rounded-md bg-kumo-tint p-2"><div className="text-lg font-semibold tabular-nums">{fmtN(selNode.blocked)}</div><Text variant="secondary" size="xs">{tr("bloqueados")}</Text></div>
                  <div className="rounded-md bg-kumo-tint p-2"><div className="text-lg font-semibold tabular-nums">{fmtN(selNode.suspicious)}</div><Text variant="secondary" size="xs">{tr("suspeitos")}</Text></div>
                </div>
                {selNode.kind === "ip" && <div className="flex gap-2"><Button size="sm" variant="primary" onClick={() => onInvestigate(selNode.label)}>{tr("Investigar IP")}</Button>
                  <Button size="sm" variant="secondary" onClick={() => { setDIp(selNode.label); setIp(selNode.label); }}>{tr("Focar")}</Button></div>}
                {selNode.kind === "asn" && <Button size="sm" variant="secondary" onClick={() => { const v = selNode.label.replace(/^AS/, ""); setDAsn(v); setAsn(v); }}>{tr("Focar neste ASN")}</Button>}
                <Text bold size="sm">{tr("Ligado a (")}{related.length})</Text>
                <ul className="flex flex-col gap-1">
                  {related.slice(0, 25).map((r) => (
                    <li key={r.id}><button type="button" className="flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left text-xs hover:bg-kumo-tint" onClick={() => { reveal(r.id); setSel(r.id); }}>
                      <Mono className="truncate">{r.label}</Mono><span className="tabular-nums text-kumo-subtle">{fmtN(r.n)}</span></button></li>
                  ))}
                </ul>
              </>
            )}
          </aside>
        </div>
      </div>
    </div>
  );
}
