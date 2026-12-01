// Modelo estruturado do relatório (JSON). A camada de PDF só lê este modelo; nada de consulta ao banco lá.

export type Kind = "weekly" | "monthly";

export interface Delta { cur: number; prev: number; pct: number | null }

export type CategoryId = "sqli" | "rce" | "xss" | "ssrf" | "traversal" | "auth" | "ratelimit" | "bots" | "recon" | "managed" | "other";

export type ReasonId = "detect_mode" | "exception" | "challenge_solved" | "evasion" | "outside_waf" | "rejected_by_origin";

export interface Finding {
  id: string;
  title: string;
  /** 1 Baixa · 2 Média · 3 Alta · 4 Crítica */
  severity: 1 | 2 | 3 | 4;
  /** 1 baixa · 2 média · 3 alta: quanto do problema chega (ou pode chegar) à aplicação */
  exposure: 1 | 2 | 3;
  /** 1 baixo · 2 médio · 3 alto esforço de correção */
  effort: 1 | 2 | 3;
  events: number;
  /** Impacto potencial no negócio, em linguagem de gestão. */
  impact: string;
  /** O que foi observado (números do período, sem payload). */
  detail: string;
  /** Mitigação rápida na borda (virtual patching). */
  waf?: string;
  /** Correção definitiva na aplicação/infraestrutura. */
  app?: string;
  owners: string[];
  /** Como validar depois de corrigir. */
  validate: string;
  score: number;
  priority: "P1" | "P2" | "P3" | "P4";
}

export interface Evidence {
  host: string;
  method: string;
  /** Rota normalizada (ids, tokens e e-mails trocados por marcadores). */
  path: string;
  /** Chaves do query string, sem valores. */
  query: string;
  /** Regra acionada (descrição) ou "—" quando nenhuma. */
  rule: string;
  action: string;
  originStatus: string;
  events: number;
  /** Padrão detectado (ex.: "payload:union select"), mascarado. */
  match: string;
  category: CategoryId;
  reason: ReasonId;
}

export interface ReportModel {
  meta: {
    kind: Kind;
    title: string;
    from: string;
    to: string;
    prevFrom: string;
    prevTo: string;
    generatedAt: string;
    /** Ex.: "todas as zonas (4)" ou o nome do domínio. */
    scope: string;
    zones: string[];
    lang: "pt" | "en";
    utcOffsetHours: number;
    /** Rótulos do período já formatados no fuso do relatório. */
    periodLabel: string;
    prevLabel: string;
  };
  exec: {
    totals: {
      events: Delta; mitigated: Delta; monitored: Delta; passed: Delta; escaped: Delta; reached: Delta; ips: Delta;
    };
    efficacy: { pct: number | null; prevPct: number | null; mitigated: number; escaped: number };
    incidents: { total: number; open: number; critical: number; exposed: number };
    byZone: { zone: string; events: number; mitigated: number; escaped: number; reached: number; efficacy: number | null }[];
    risks: Finding[];
    plan: { short: Finding[]; medium: Finding[] };
  };
  /** Resumo em tom executivo (primeira página do PDF e aba "Resumo executivo"). */
  summary: {
    status: "ok" | "attention" | "critical";
    headline: string;
    subline: string;
    attempts: Delta;
    compare: { key: "events" | "mitigated" | "monitored" | "escaped" | "reached" | "ips"; delta: Delta }[];
    efficacy: { pct: number | null; prevPct: number | null };
    incidents: { total: number; open: number; resolved: number };
    response: { mttaMin: number | null; slaMin: number; breached: number };
    attention: { level: "alert" | "warn" | "ok"; title: string; detail: string }[];
    domains: { zone: string; status: "ok" | "attention" | "critical"; efficacy: number | null }[];
    countries: { name: string; share: number }[];
  };
  tech: {
    daily: { day: string; mitigated: number; monitored: number; escaped: number; other: number }[];
    categories: { id: CategoryId; label: string; events: number; mitigated: number; monitored: number; escaped: number; reached: number }[];
    endpoints: { host: string; method: string; path: string; events: number; mitigated: number; escaped: number; reached: number }[];
    countries: { code: string; name: string; events: number; escaped: number }[];
    asns: { asn: string; desc: string; events: number; escaped: number }[];
    unmitigated: {
      total: number;
      reached: number;
      reasons: { id: ReasonId; label: string; explain: string; events: number; reached: number; share: number }[];
      evidence: Evidence[];
      rules: { rule: string; source: string; events: number; suspicious: number; reached: number; kind: "log" | "skip" }[];
      /** Indicador que os eventos não medem: origem alcançável sem passar pelo WAF. */
      originExposure: { count: number; hosts: string[]; note: string };
    };
    posture: { zone: string; score: number; grade: string; fails: { title: string; fix: string }[] }[];
    findings: Finding[];
  };
  notes: string[];
}
