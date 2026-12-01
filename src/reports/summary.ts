// Resumo em tom executivo: só reorganiza números que o relatório já calcula (mais 2 leituras pequenas:
// tempo de resposta dos incidentes e "alvos encontrados"). Sem coleta nova.

import type { Env } from "../env";
import { tr } from "../i18n";
import { socMetrics } from "../soc";
import { targetsReport } from "../targets";
import type { ReportModel } from "./types";

type Summary = ReportModel["summary"];

export async function buildSummary(env: Env, m: Omit<ReportModel, "summary">, zoneIds: string[]): Promise<Summary> {
  const e = m.exec;
  const days = Math.max(1, Math.ceil((Date.parse(m.meta.to) - Date.parse(m.meta.from)) / 86400_000));
  let mtta: number | null = null, slaMin = Number(env.SLA_ACK_MINUTES) || 30, breached = 0;
  try {
    const s = await socMetrics(env, zoneIds, days);
    mtta = s.mttaMin == null ? null : Math.round(s.mttaMin); slaMin = s.slaAckMinutes; breached = s.slaBreached;
  } catch { /* sem métricas de incidente */ }
  let strong = 0, tPaths = 0;
  const hours = days * 24;
  for (const z of zoneIds.slice(0, 6)) {
    try { const t = await targetsReport(env, z, hours); strong += t.totals.strong; tPaths += t.totals.paths; } catch { /* zona sem dados */ }
  }

  const eff = e.efficacy;
  const attention: Summary["attention"] = [];
  if (breached > 0) attention.push({ level: "alert", title: tr("{0} incidente(s) grave(s) sem responsável além da meta de resposta", [breached]),
    detail: tr("Passou de {0} minutos sem a primeira resposta. Recomendação: a coordenação do plantão deve designar um responsável hoje.", [slaMin]) });
  if (strong > 0) attention.push({ level: "warn", title: tr("Atacante(s) acertaram páginas reais do site ({0})", [strong]),
    detail: tr("Quem acessa várias páginas internas que existem de fato provavelmente conhece o sistema. Recomendação: revisar quem pode acessar essas páginas e manter a origem bloqueada.") });
  if (m.exec.totals.reached.cur > 0) attention.push({ level: "warn", title: tr("{0} tentativa(s) suspeita(s) chegaram ao site sem bloqueio", [m.exec.totals.reached.cur]),
    detail: tr("O site respondeu a pedidos com sinal de ataque. Recomendação: a equipe técnica deve avaliar e criar a regra de proteção correspondente.") });
  if (m.tech.unmitigated.originExposure.count > 0) attention.push({ level: "warn", title: tr("Servidor de origem acessível sem passar pela proteção"),
    detail: tr("Quem descobre o endereço do servidor pode atacá-lo direto. Recomendação: restringir o acesso apenas à proteção da Cloudflare.") });
  const weak = m.tech.posture.filter((p) => p.score < 70);
  if (weak.length) attention.push({ level: "warn", title: tr("{0} domínio(s) com configuração de segurança abaixo do esperado", [weak.length]),
    detail: tr("Há ajustes simples pendentes (por exemplo, criptografia e limites de acesso). Recomendação: priorizar na rotina da equipe.") });
  if (!attention.length) attention.push({ level: "ok", title: tr("Nada exige decisão neste período"), detail: tr("Nenhum ataque chegou ao site sem bloqueio e não há incidente fora da meta de resposta.") });
  if (eff.pct !== null && eff.pct >= 95) attention.push({ level: "ok", title: tr("A proteção automática barrou {0}% dos ataques", [eff.pct.toFixed(1).replace(/\.0$/, "")]), detail: tr("Comparado ao período anterior: {0}.", [eff.prevPct === null ? tr("sem base de comparação") : `${eff.prevPct.toFixed(1)}%`]) });

  const domains: Summary["domains"] = e.byZone.slice(0, 12).map((z) => {
    const p = m.tech.posture.find((x) => x.zone === z.zone);
    const st = z.efficacy !== null && z.efficacy < 85 ? "critical" : (z.efficacy !== null && z.efficacy < 95) || z.reached > 0 || (p && p.score < 70) ? "attention" : "ok";
    return { zone: z.zone, status: st as "ok" | "attention" | "critical", efficacy: z.efficacy };
  });

  const crit = (eff.pct !== null && eff.pct < 85) || (e.incidents.critical > 0 && e.incidents.open > 0);
  const status: Summary["status"] = crit ? "critical" : attention.some((a) => a.level !== "ok") ? "attention" : "ok";
  const pts = attention.filter((a) => a.level !== "ok").length;
  const total = m.tech.countries.reduce((s, c) => s + c.events, 0) || 1;
  const top = m.tech.countries.slice(0, 4).map((c) => ({ name: c.name || c.code || tr("Desconhecido"), share: c.events / total }));
  const rest = 1 - top.reduce((s, c) => s + c.share, 0);
  if (rest > 0.005 && m.tech.countries.length > 4) top.push({ name: tr("Outros"), share: rest });

  return {
    status,
    headline: status === "ok" ? tr("Situação geral: sob controle") : status === "attention" ? tr("Situação geral: atenção") : tr("Situação geral: crítica"),
    subline: status === "ok" ? tr("Nenhum ataque causou impacto nos sites neste período.")
      : status === "attention" ? tr("A proteção funcionou, mas {0} ponto(s) pedem decisão da equipe.", [pts])
      : tr("Há incidente crítico em aberto ou proteção abaixo do esperado: priorize a equipe de segurança."),
    attempts: e.totals.events,
    compare: ((["events", "mitigated", "monitored", "escaped", "reached", "ips"] as const).map((key) => ({ key, delta: e.totals[key] }))),
    efficacy: { pct: eff.pct, prevPct: eff.prevPct },
    incidents: { total: e.incidents.total, open: e.incidents.open, resolved: Math.max(0, e.incidents.total - e.incidents.open) },
    response: { mttaMin: mtta, slaMin, breached },
    attention: attention.slice(0, 5), domains, countries: top,
  };
}
