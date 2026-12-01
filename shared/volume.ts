// Consumo e volumetria: leitura sobre linhas já agregadas pela Cloudflare (httpRequestsAdaptiveGroups).
// Funções puras, testáveis sem rede.

export interface VolRow { key: string; requests: number; respBytes: number; reqBytes: number }
export type VolFlag = "concentrado" | "envio_grande" | "resposta_grande";

export interface VolFlagged extends VolRow {
  respShare: number;        // fatia do total de bytes de resposta (0..1)
  avgResp: number;          // bytes de resposta por requisição
  avgReq: number;           // bytes enviados pelo cliente por requisição
  flags: VolFlag[];
}

export interface VolOpts { shareMin?: number; avgReqMin?: number; avgRespMin?: number; minRequests?: number }

/** Marca linhas que se destacam: muita banda sozinha, envio grande por requisição, resposta grande por requisição. */
export function flagVolume(rows: VolRow[], totalResp: number, o: VolOpts = {}): VolFlagged[] {
  const shareMin = o.shareMin ?? 0.25, avgReqMin = o.avgReqMin ?? 256 * 1024, avgRespMin = o.avgRespMin ?? 5 * 1024 * 1024, minReq = o.minRequests ?? 5;
  return rows.map((r) => {
    const avgResp = r.requests ? r.respBytes / r.requests : 0, avgReq = r.requests ? r.reqBytes / r.requests : 0;
    const respShare = totalResp > 0 ? r.respBytes / totalResp : 0;
    const flags: VolFlag[] = [];
    if (r.requests >= minReq) {
      if (respShare >= shareMin) flags.push("concentrado");
      if (avgReq >= avgReqMin) flags.push("envio_grande");
      if (avgResp >= avgRespMin) flags.push("resposta_grande");
    }
    return { ...r, respShare, avgResp, avgReq, flags };
  });
}

/** Horas em que a banda passou de `factor` vezes a mediana da janela (e de um piso mínimo, em bytes). */
export function byteSpikes(series: { t: string; bytes: number }[], factor = 3, floor = 50 * 1024 * 1024): { t: string; bytes: number; ratio: number }[] {
  const v = series.map((s) => s.bytes).sort((a, b) => a - b);
  if (v.length < 6) return [];
  const m = v.length % 2 ? v[(v.length - 1) / 2] : (v[v.length / 2 - 1] + v[v.length / 2]) / 2;
  if (m <= 0) return [];
  return series.filter((s) => s.bytes >= floor && s.bytes >= m * factor).map((s) => ({ t: s.t, bytes: s.bytes, ratio: Math.round((s.bytes / m) * 10) / 10 }));
}
