// Linha de base por hora do dia: compara as últimas horas com as MESMAS horas dos dias anteriores (mediana + MAD).
// Evita falsos alarmes da sazonalidade diária (ex.: tráfego sempre maior às 14h) que a comparação "24 h x 24 h" não resolve.

export interface HourCount { zone: string; hour: string; n: number } // hour = "YYYY-MM-DDTHH" (UTC)
export interface BaselineFlag { zone: string; current: number; median: number; mad: number; threshold: number; ratio: number; samples: number }
export interface BaselineOpts { windowHours?: number; days?: number; minCurrent?: number; factor?: number; madK?: number; minSamples?: number }

export const median = (a: number[]): number => {
  if (!a.length) return 0;
  const s = [...a].sort((x, y) => x - y), m = Math.floor(s.length / 2);
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

const key = (ms: number) => new Date(ms).toISOString().slice(0, 13);

export function baselineFlags(rows: HourCount[], nowMs: number, o: BaselineOpts = {}): BaselineFlag[] {
  const W = o.windowHours ?? 3, D = o.days ?? 14, minCur = o.minCurrent ?? 30, factor = o.factor ?? 2, k = o.madK ?? 3, minSamples = o.minSamples ?? 5;
  const byZone = new Map<string, Map<string, number>>();
  for (const r of rows) (byZone.get(r.zone) ?? byZone.set(r.zone, new Map()).get(r.zone)!).set(r.hour, r.n);
  const endHour = Math.floor(nowMs / 3600_000) * 3600_000; // só horas completas
  const out: BaselineFlag[] = [];
  for (const [zone, hours] of byZone) {
    const sum = (endMs: number) => {
      let t = 0, seen = false;
      for (let i = 1; i <= W; i++) { const v = hours.get(key(endMs - i * 3600_000)); if (v !== undefined) { t += v; seen = true; } }
      return { t, seen };
    };
    const cur = sum(endHour).t;
    const samples: number[] = [];
    for (let d = 1; d <= D; d++) { const s = sum(endHour - d * 86400_000); if (s.seen) samples.push(s.t); }
    if (samples.length < minSamples) continue; // histórico curto demais para confiar na linha de base
    const med = median(samples), mad = median(samples.map((x) => Math.abs(x - med)));
    const threshold = med + k * Math.max(mad, 1, 0.1 * med);
    const ratio = cur / Math.max(med, 1);
    if (cur >= minCur && cur > threshold && ratio >= factor) out.push({ zone, current: cur, median: med, mad, threshold: Math.round(threshold), ratio: +ratio.toFixed(1), samples: samples.length });
  }
  return out.sort((a, b) => b.ratio - a.ratio);
}
