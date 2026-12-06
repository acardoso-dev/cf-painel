// Mapa-múndi: origem do tráfego e das ameaças por país, com métricas selecionáveis e detalhe por país.

import { useMemo, useRef, useState } from "react";
import { geoCentroid, geoNaturalEarth1, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { FeatureCollection, Geometry } from "geojson";
import atlas from "world-atlas/countries-110m.json";
import { Button, Select, Switch, Text } from "@cloudflare/kumo";
import { CornersOutIcon } from "@phosphor-icons/react";
import { api, fmtN, qs, type Filters } from "./lib";
import { COUNTRIES } from "./countries";
import { ErrorBanner, Kpi, Loading, Mono, Section, useApi } from "./ui";
import { tr, countryName } from "./i18n";

interface Row { cc: string; n: number; blocked: number; challenged: number; mitigated: number; suspicious: number; ips: number; asns: number }
interface Geo { countries: Row[]; asns: { asn: string; desc: string | null; cc: string | null; n: number; blocked: number; ips: number }[] }
interface Detail { detail: { country: string; ips: { ip: string; asn: string | null; n: number; blocked: number; suspicious: number }[]; paths: { path: string; n: number }[]; asns: { asn: string; desc: string | null; n: number }[] } }

const METRICS: Record<string, { label: string; get: (r: Row) => number; color: string }> = {
  n: { label: tr("Requisições (eventos)"), get: (r) => r.n, color: "#3b82f6" },
  blocked: { label: tr("Bloqueios (heatmap)"), get: (r) => r.blocked, color: "#ef4444" },
  challenged: { label: tr("Desafios"), get: (r) => r.challenged, color: "#f59e0b" },
  suspicious: { label: tr("Sinais de ataque (hunting)"), get: (r) => r.suspicious, color: "#a855f7" },
  ips: { label: tr("IPs distintos"), get: (r) => r.ips, color: "#14b8a6" },
};

const W = 960, H = 500;
const NUM2CC = new Map<number, string>(Object.entries(COUNTRIES).filter(([, v]) => v[0] > 0).map(([cc, v]) => [v[0], cc]));
const world = feature(atlas as any, (atlas as any).objects.countries) as unknown as FeatureCollection<Geometry, { name: string }>;
const projection = geoNaturalEarth1().fitSize([W, H], world);
const toPath = geoPath(projection);
const SHAPES = world.features.map((f) => ({ id: String(f.id ?? ""), cc: NUM2CC.get(Number(f.id)), d: toPath(f) ?? "", name: (f.properties as any)?.name as string }));
// Centroide geográfico de cada país (para desenhar as linhas de conexão animadas), já projetado em coordenadas de tela.
const CENTROIDS = new Map<string, [number, number]>(
  world.features.map((f) => { const cc = NUM2CC.get(Number(f.id)); return cc ? [cc, projection(geoCentroid(f)) as [number, number]] : null; }).filter((x): x is [string, [number, number]] => x !== null),
);
// Ponto de destino das linhas é só visual (meio do Atlântico) — não representa a localização real de nenhuma origin,
// já que a Cloudflare serve cada zona pela borda mais próxima do visitante, não de um servidor único.
const DEST: [number, number] = projection([-28, 12]) as [number, number];

/** Curva (Bézier quadrática) arqueada entre dois pontos de tela — visual de "linha de voo", como em mapas de ataque. */
function arcPath([x1, y1]: [number, number], [x2, y2]: [number, number]) {
  const dist = Math.hypot(x2 - x1, y2 - y1);
  const cx = (x1 + x2) / 2, cy = (y1 + y2) / 2 - Math.min(dist * 0.3, 140);
  return `M${x1},${y1} Q${cx},${cy} ${x2},${y2}`;
}

export function WorldMap({ zoneId, hours, onInvestigate, onFilter }: { zoneId: string; hours: number; onInvestigate: (ip: string) => void; onFilter: (f: Filters, h?: number) => void }) {
  const [metric, setMetric] = useState("blocked");
  const [liveConn, setLiveConn] = useState(true);
  const [sel, setSel] = useState<string | null>(null);
  const [tip, setTip] = useState<{ x: number; y: number; cc: string } | null>(null);
  const [view, setView] = useState({ k: 1, x: 0, y: 0 });
  const box = useRef<HTMLDivElement>(null);
  const drag = useRef<{ x: number; y: number; vx: number; vy: number; moved: boolean } | null>(null);
  const { data, error, loading } = useApi(() => api<Geo>(`/api/zones/${zoneId}/geo${qs({ hours })}`), [zoneId, hours]);
  const det = useApi(() => (sel ? api<Detail>(`/api/zones/${zoneId}/geo${qs({ hours, country: sel })}`) : Promise.resolve(null)), [zoneId, hours, sel]);

  const m = METRICS[metric];
  const byCc = useMemo(() => new Map((data?.countries ?? []).map((r) => [r.cc, r])), [data]);
  const max = Math.max(1, ...(data?.countries ?? []).map(m.get));
  const ranked = useMemo(() => [...(data?.countries ?? [])].sort((a, b) => m.get(b) - m.get(a)).filter((r) => m.get(r) > 0).slice(0, 12), [data, m]);
  const tot = useMemo(() => (data?.countries ?? []).reduce((a, r) => ({ n: a.n + r.n, blocked: a.blocked + Number(r.blocked || 0), ips: a.ips + r.ips }), { n: 0, blocked: 0, ips: 0 }), [data]);
  const name = (cc: string) => countryName(cc, COUNTRIES[cc]?.[1]);

  const onWheel = (e: React.WheelEvent) => {
    const r = box.current!.getBoundingClientRect();
    const sx = ((e.clientX - r.left) / r.width) * W, sy = ((e.clientY - r.top) / r.height) * H;
    setView((v) => { const k = Math.min(8, Math.max(1, v.k * (e.deltaY < 0 ? 1.2 : 1 / 1.2))); return k === 1 ? { k, x: 0, y: 0 } : { k, x: sx - ((sx - v.x) / v.k) * k, y: sy - ((sy - v.y) / v.k) * k }; });
  };

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <Select aria-label={tr("Métrica do mapa")} className="w-72" value={metric} onValueChange={(v) => v && setMetric(v)} items={Object.fromEntries(Object.entries(METRICS).map(([k, v]) => [k, v.label]))} />
        <Button size="sm" variant="secondary" icon={<CornersOutIcon />} onClick={() => setView({ k: 1, x: 0, y: 0 })}>{tr("Reiniciar zoom")}</Button>
        <Switch size="sm" checked={liveConn} onCheckedChange={setLiveConn} label={tr("Conexões animadas")} />
        <Text variant="secondary" size="xs">{tr("Cor mais forte = mais volume. Clique em um país para ver os IPs, ASNs e caminhos.")}</Text>
      </div>
      {loading && !data ? <Loading /> : error ? <ErrorBanner message={error} /> : data && (
        <>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            <Kpi label={tr("Países de origem")} value={fmtN(data.countries.length)} />
            <Kpi label={tr("Eventos")} value={fmtN(tot.n)} />
            <Kpi label={tr("Bloqueios")} value={fmtN(tot.blocked)} sub={tot.n ? tr("{0}% dos eventos", [Math.round((tot.blocked / tot.n) * 100)]) : undefined} />
            <Kpi label={tr("País líder")} value={ranked[0] ? name(ranked[0].cc) : "—"} sub={ranked[0] ? `${fmtN(m.get(ranked[0]))} · ${m.label}` : undefined} />
          </div>
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
            <Section title={tr("Origem geográfica")} flush>
              <div ref={box} className="relative cursor-grab overflow-hidden bg-kumo-tint active:cursor-grabbing"
                onWheel={onWheel}
                onPointerDown={(e) => { drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y, moved: false }; }}
                onPointerMove={(e) => {
                  const d = drag.current; if (!d) return;
                  const r = box.current!.getBoundingClientRect(); const dx = ((e.clientX - d.x) / r.width) * W, dy = ((e.clientY - d.y) / r.height) * H;
                  if (Math.abs(dx) + Math.abs(dy) > 3) d.moved = true;
                  if (d.moved && view.k > 1) setView((v) => ({ ...v, x: d.vx + dx, y: d.vy + dy }));
                }}
                onPointerUp={() => { setTimeout(() => { drag.current = null; }, 0); }}
                onMouseLeave={() => setTip(null)}>
                <svg viewBox={`0 0 ${W} ${H}`} className="block w-full" role="img" aria-label={tr("Mapa-múndi com a origem dos eventos por país")}>
                  <style>{"@keyframes map-flow { to { stroke-dashoffset: -32; } } @keyframes map-pulse { 0% { r: 3; stroke-opacity: 0.9; } 100% { r: 17; stroke-opacity: 0; } }"}</style>
                  <g transform={`translate(${view.x},${view.y}) scale(${view.k})`}>
                    {SHAPES.map((s) => {
                      const r = s.cc ? byCc.get(s.cc) : undefined; const v = r ? m.get(r) : 0;
                      const active = s.cc && sel === s.cc;
                      return (
                        <path key={s.id || s.name} d={s.d} className={v ? "" : "text-kumo-base"} fill={v ? m.color : "currentColor"}
                          fillOpacity={v ? 0.18 + 0.82 * Math.sqrt(v / max) : 1} stroke={active ? "#fff" : "var(--color-kumo-line, #888)"} strokeWidth={(active ? 1.6 : 0.4) / view.k}
                          style={{ cursor: s.cc && r ? "pointer" : "default" }}
                          onMouseMove={(e) => { if (s.cc && r) { const b = box.current!.getBoundingClientRect(); setTip({ x: e.clientX - b.left, y: e.clientY - b.top, cc: s.cc }); } }}
                          onMouseLeave={() => setTip(null)}
                          onClick={() => { if (drag.current?.moved) return; if (s.cc && r) setSel(sel === s.cc ? null : s.cc); }} />
                      );
                    })}
                    {liveConn && ranked.map((r) => {
                      const o = CENTROIDS.get(r.cc);
                      if (!o) return null;
                      const v = m.get(r), frac = Math.sqrt(v / max);
                      const d = arcPath(o, DEST);
                      const dur = (2.6 - frac * 1.4).toFixed(2); // mais eventos = pulso mais rápido
                      return (
                        <g key={`conn-${r.cc}`} pointerEvents="none">
                          <path d={d} fill="none" stroke={m.color} strokeOpacity={0.12 + frac * 0.18} strokeWidth={0.6 + frac * 1.4} />
                          <path d={d} fill="none" stroke={m.color} strokeOpacity={0.5 + frac * 0.4} strokeWidth={0.8 + frac * 1.2}
                            strokeDasharray="1.5 14" strokeLinecap="round" style={{ animation: `map-flow ${dur}s linear infinite` }} />
                          <circle cx={o[0]} cy={o[1]} r={2.2 + frac * 2.2} fill={m.color} />
                          <circle cx={o[0]} cy={o[1]} r={3} fill="none" stroke={m.color} strokeWidth={1.4}
                            style={{ animation: `map-pulse ${(1.4 - frac * 0.5).toFixed(2)}s ease-out infinite`, transformOrigin: `${o[0]}px ${o[1]}px` }} />
                        </g>
                      );
                    })}
                    {liveConn && ranked.length > 0 && (
                      <g pointerEvents="none">
                        <title>{tr("Ponto de chegada ilustrativo — a Cloudflare atende cada visitante pela borda mais próxima dele, não por um servidor único.")}</title>
                        <circle cx={DEST[0]} cy={DEST[1]} r={5} fill="#fff" stroke="#0f172a" strokeWidth={1.5} />
                        <circle cx={DEST[0]} cy={DEST[1]} r={9} fill="none" stroke="#fff" strokeOpacity={0.6} strokeWidth={1}
                          style={{ animation: "map-pulse 1.8s ease-out infinite", transformOrigin: `${DEST[0]}px ${DEST[1]}px` }} />
                        <text x={DEST[0]} y={DEST[1] - 12} textAnchor="middle" fontSize={10} fontWeight={600} fill="#fff" stroke="#0f172a" strokeWidth={2.5} paintOrder="stroke">{tr("Seu site")}</text>
                      </g>
                    )}
                  </g>
                </svg>
                {tip && byCc.get(tip.cc) && (
                  <div className="pointer-events-none absolute z-10 rounded-md border border-kumo-line bg-kumo-base px-3 py-2 text-xs shadow-lg" style={{ left: Math.min(tip.x + 12, (box.current?.clientWidth ?? 600) - 200), top: tip.y + 12 }}>
                    <div className="font-semibold">{name(tip.cc)}</div>
                    <div className="tabular-nums text-kumo-subtle">{fmtN(byCc.get(tip.cc)!.n)} {tr("eventos ·")} {fmtN(byCc.get(tip.cc)!.blocked)} {tr("bloqueios ·")} {fmtN(byCc.get(tip.cc)!.ips)} {tr("IPs")}</div>
                  </div>
                )}
                {data.countries.length === 0 && <div className="absolute inset-0 flex items-center justify-center"><Text variant="secondary">{tr("Sem eventos com país neste período.")}</Text></div>}
              </div>
            </Section>

            <div className="flex flex-col gap-4">
              {sel ? (
                <Section title={`${name(sel)} (${sel})`} right={<Button size="xs" variant="ghost" onClick={() => setSel(null)}>{tr("Fechar")}</Button>}>
                  {det.loading && !det.data ? <Loading /> : det.error ? <ErrorBanner message={det.error} /> : det.data?.detail && (
                    <div className="flex flex-col gap-3">
                      <Button size="sm" variant="secondary" onClick={() => onFilter({ country: sel }, hours)}>{tr("Ver eventos de")} {sel}</Button>
                      <Text bold size="sm">{tr("IPs mais ativos")}</Text>
                      <ul className="flex flex-col gap-1">{det.data.detail.ips.map((r) => (
                        <li key={r.ip}><button type="button" className="flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left text-xs hover:bg-kumo-tint" onClick={() => onInvestigate(r.ip)}>
                          <Mono>{r.ip}</Mono><span className="tabular-nums text-kumo-subtle">{fmtN(r.n)}{r.blocked ? ` · ${fmtN(r.blocked)} bloq.` : ""}</span></button></li>))}</ul>
                      <Text bold size="sm">{tr("ASNs")}</Text>
                      <ul className="flex flex-col gap-1">{det.data.detail.asns.map((r) => (<li key={r.asn} className="flex justify-between gap-2 px-2 text-xs"><span className="truncate">{tr("AS")}{r.asn} {r.desc ?? ""}</span><span className="tabular-nums text-kumo-subtle">{fmtN(r.n)}</span></li>))}</ul>
                      <Text bold size="sm">{tr("Caminhos mais acessados")}</Text>
                      <ul className="flex flex-col gap-1">{det.data.detail.paths.map((r) => (<li key={r.path} className="flex justify-between gap-2 px-2 text-xs"><Mono className="truncate">{r.path}</Mono><span className="tabular-nums text-kumo-subtle">{fmtN(r.n)}</span></li>))}</ul>
                    </div>
                  )}
                </Section>
              ) : (
                <Section title={tr("Top países · {0}", [m.label])}>
                  <ul className="flex flex-col gap-1.5">
                    {ranked.map((r) => (
                      <li key={r.cc}><button type="button" className="relative block w-full overflow-hidden rounded px-2 py-1 text-left text-xs hover:bg-kumo-tint" onClick={() => setSel(r.cc)}>
                        <span className="absolute inset-y-0 left-0 opacity-25" style={{ width: `${(m.get(r) / max) * 100}%`, background: m.color }} />
                        <span className="relative flex justify-between gap-2"><span>{name(r.cc)}</span><span className="tabular-nums">{fmtN(m.get(r))}</span></span></button></li>
                    ))}
                  </ul>
                </Section>
              )}
              <Section title={tr("Concentração por ASN")} description={tr("Redes que mais geram eventos.")}>
                <ul className="flex flex-col gap-1">
                  {data.asns.map((a) => (<li key={a.asn} className="flex justify-between gap-2 text-xs"><span className="truncate" title={a.desc ?? ""}>{tr("AS")}{a.asn} {a.desc ?? ""}</span><span className="tabular-nums text-kumo-subtle">{fmtN(a.n)}</span></li>))}
                </ul>
              </Section>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
