// Gráficos compartilhados (Kumo TimeseriesChart + ECharts com tree-shaking).
import { useEffect, useMemo, useRef } from "react";
import { ChartPalette, SankeyChart, TimeseriesChart } from "@cloudflare/kumo";
import type { TimeseriesData } from "@cloudflare/kumo/components/chart";
import * as echarts from "echarts/core";
import { BarChart, LineChart, SankeyChart as EchartsSankey } from "echarts/charts";
import {
  AriaComponent, AxisPointerComponent, GridComponent, LegendComponent, MarkAreaComponent,
  MarkLineComponent, TooltipComponent,
} from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { ACTION_LABELS, actionClass, fmtN, type ActionClass } from "./lib";
import { tr } from "./i18n";

echarts.use([
  LineChart, BarChart, EchartsSankey, GridComponent, TooltipComponent, AxisPointerComponent, LegendComponent,
  MarkLineComponent, MarkAreaComponent, AriaComponent, CanvasRenderer,
]);

const CATS: ActionClass[] = ["block", "challenge", "log", "allow", "other"];

export function actionColor(c: ActionClass, dark: boolean) {
  switch (c) {
    case "block": return ChartPalette.semantic("Attention", dark);
    case "challenge": return ChartPalette.semantic("Warning", dark);
    case "allow": return ChartPalette.semantic("Success", dark);
    case "log": return ChartPalette.categorical(0, dark);
    default: return ChartPalette.categorical(3, dark);
  }
}

export function Legend({ series }: { series: TimeseriesData[] }) {
  return (
    <div className="mt-2 flex flex-wrap gap-4 text-xs text-kumo-subtle">
      {series.map((x) => (
        <span key={x.name} className="flex items-center gap-1.5">
          <span className="inline-block size-2.5 rounded-sm" style={{ background: x.color }} />
          {x.name}
        </span>
      ))}
    </div>
  );
}

/** Série temporal de eventos por classe de ação (buckets "YYYY-MM-DDTHH" ou "YYYY-MM-DD"). */
export function ActionTimeline({ timeline, bucket, hours, dark, height = 260, type = "bar" }: {
  timeline: { bucket: string; action: string; n: number }[]; bucket: "hour" | "day"; hours: number; dark: boolean;
  height?: number; type?: "bar" | "line";
}) {
  const series = useMemo(() => {
    const step = bucket === "hour" ? 3600_000 : 86400_000;
    const start = Math.floor((Date.now() - hours * 3600_000) / step) * step;
    const times: number[] = [];
    for (let t = start; t <= Date.now(); t += step) times.push(t);
    const parse = (b: string) => Date.parse(bucket === "hour" ? `${b}:00:00Z` : `${b}T00:00:00Z`);
    const acc = Object.fromEntries(CATS.map((c) => [c, new Map<number, number>()])) as Record<ActionClass, Map<number, number>>;
    for (const r of timeline) {
      const m = acc[actionClass(r.action)];
      const t = parse(r.bucket);
      m.set(t, (m.get(t) || 0) + r.n);
    }
    return CATS.filter((c) => acc[c].size > 0).map((c) => ({
      name: ACTION_LABELS[c], color: actionColor(c, dark),
      data: times.map((t) => [t, acc[c].get(t) || 0] as [number, number]),
    }));
  }, [timeline, bucket, hours, dark]);
  return (
    <>
      <TimeseriesChart echarts={echarts as never} isDarkMode={dark} type={type} data={series} height={height}
        yAxisMinInterval={1} yAxisName={tr("Eventos")} tooltipValueFormat={(v) => fmtN(v)} />
      <Legend series={series} />
    </>
  );
}

function withAlpha(hex: string, a: number) {
  const h = hex.replace("#", "");
  const n = h.length === 3 ? h.split("").map((c) => c + c).join("") : h;
  const r = parseInt(n.slice(0, 2), 16) || 0, g = parseInt(n.slice(2, 4), 16) || 0, b = parseInt(n.slice(4, 6), 16) || 0;
  return `rgba(${r},${g},${b},${a})`;
}

/**
 * Linha do tempo em "rio" — área empilhada e suavizada, com gradiente esmaecendo até transparente,
 * no estilo de monitores de tráfego como o GlassWire. ECharts puro (o TimeseriesChart do Kumo só
 * cobre line/bar), reaproveitando os módulos já registrados acima.
 */
export function FlowTimeline({ series, dark, height = 220 }: {
  series: { name: string; color: string; data: [number, number][] }[]; dark: boolean; height?: number;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const chart = echarts.init(el, undefined, { renderer: "canvas" });
    const axisColor = dark ? "#94a3b8" : "#64748b", splitColor = dark ? "#1e293b" : "#e2e8f0";
    chart.setOption({
      grid: { left: 8, right: 12, top: 10, bottom: 26, containLabel: true },
      xAxis: { type: "time", axisLabel: { color: axisColor, fontSize: 11 }, axisLine: { lineStyle: { color: splitColor } }, splitLine: { show: false } },
      yAxis: { type: "value", minInterval: 1, axisLabel: { color: axisColor, fontSize: 11 }, splitLine: { lineStyle: { color: splitColor } } },
      tooltip: { trigger: "axis", axisPointer: { type: "line" }, valueFormatter: (v: number) => fmtN(v) },
      series: series.map((s) => ({
        name: s.name, type: "line", stack: "total", smooth: 0.35, symbol: "none", lineStyle: { width: 0.5, color: s.color },
        areaStyle: { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: withAlpha(s.color, 0.8) }, { offset: 1, color: withAlpha(s.color, 0.05) }]) },
        data: s.data,
      })),
    });
    const ro = new ResizeObserver(() => chart.resize());
    ro.observe(el);
    return () => { ro.disconnect(); chart.dispose(); };
  }, [series, dark]);
  if (!series.length) return null;
  return (
    <>
      <div ref={ref} style={{ height }} />
      <Legend series={series.map((s) => ({ name: s.name, color: s.color, data: s.data }))} />
    </>
  );
}

/** Série temporal genérica: linhas com chaves -> valores. */
export function MultiSeries({ points, keys, colors, dark, height = 260, type = "line", yName }: {
  points: { t: number; [k: string]: number }[]; keys: string[]; colors?: Record<string, string>; dark: boolean;
  height?: number; type?: "bar" | "line"; yName?: string;
}) {
  const series: TimeseriesData[] = keys.map((k, i) => ({
    name: k, color: colors?.[k] || ChartPalette.categorical(i, dark),
    data: points.map((p) => [p.t, p[k] || 0] as [number, number]),
  }));
  return (
    <>
      <TimeseriesChart echarts={echarts as never} isDarkMode={dark} type={type} data={series} height={height}
        yAxisMinInterval={1} yAxisName={yName} tooltipValueFormat={(v) => fmtN(v)} />
      <Legend series={series} />
    </>
  );
}

// ------------------------------------------------------------------ Sankey

export interface SankeyData { nodes: { name: string; value: number }[]; links: { source: number; target: number; value: number }[]; layers: string[] }

const OUTCOME_COLOR = (name: string, dark: boolean) =>
  name.startsWith("Mitigado") ? ChartPalette.semantic("Success", dark)
  : name.startsWith("Passou (origem 2xx)") ? ChartPalette.semantic("Attention", dark)
  : name.startsWith("Passou") ? ChartPalette.semantic("Warning", dark)
  : undefined;

/** Sankey do Kumo; nós de desfecho ganham cor semântica (verde mitigado, vermelho passou com 2xx). */
export function SankeyFlow({ data, dark, height = 360 }: { data: SankeyData; dark: boolean; height?: number }) {
  const nodes = data.nodes.map((n) => ({ ...n, color: OUTCOME_COLOR(n.name, dark) }));
  if (!data.links.length) return <div className="py-8 text-center text-sm text-kumo-subtle">{tr("Sem fluxo no período.")}</div>;
  return (
    <div>
      <div className="mb-1 flex justify-between px-[5%] text-xs text-kumo-subtle">
        {data.layers.map((l) => <span key={l}>{l}</span>)}
      </div>
      <SankeyChart echarts={echarts as never} isDarkMode={dark} nodes={nodes} links={data.links} height={height}
        nodeLabelLayout="inline" formatValue={(v) => fmtN(v)} linkColor="gradient" />
    </div>
  );
}
