export interface Env {
  DB: D1Database;
  ASSETS: Fetcher;
  CF_API_TOKEN: string;
  /** Opcional: token só para alterações. Sem ele, as alterações usam CF_API_TOKEN. */
  CF_API_TOKEN_WRITE?: string;
  /** "true" liga a edição na Cloudflare pelo painel. Qualquer outro valor = somente leitura. */
  ALLOW_WRITE?: string;
  /** env original (antes das configurações do painel), usado para mostrar a origem de cada valor. */
  RAW_ENV?: Env;
  ACCESS_TEAM_DOMAIN: string;
  ACCESS_AUD: string;
  ALLOWED_ZONES?: string;
  /** Quem pode alterar (sincronizar, triagem, vereditos). Ver src/authz.ts. Vazio = todos. */
  ANALYSTS?: string;
  /** JSON com as zonas por usuário/grupo. Ver src/authz.ts. Vazio = todas para todos. */
  ZONE_ACL?: string;
  /** Minutos de login recente exigidos em ações de alto risco (padrão 15; 0 desliga). Ver src/write.ts. */
  RISKY_LOGIN_MINUTES?: string;
  /** "false" desliga a aprovação de duas pessoas nas ações de alto risco (padrão: ligada). Ver src/approvals.ts. */
  RISKY_APPROVAL?: string;
  RETENTION_DAYS?: string;
  BACKFILL_HOURS?: string;
  /** IPs conhecidos (separados por vírgula) excluídos do hunting — ex.: saídas corporativas, monitoração. */
  /** Eventos mínimos de um IP sem sinal de ataque para virar incidente por volume (padrão 50). */
  INCIDENT_MIN_EVENTS?: string;
  // Limites/cotas (padrões = plano gratuito). Ver src/usage.ts.
  D1_READS_PER_DAY?: string;
  D1_WRITES_PER_DAY?: string;
  D1_MAX_DB_MB?: string;
  USAGE_SHARE?: string;
  SUBREQUEST_BUDGET?: string;
  MAX_EVENTS_PER_RUN?: string;
  EVENTS_PAGE_SIZE?: string;
  MAX_LAG_HOURS?: string;
  MIN_KEEP_HOURS?: string;
  /** Binding send_email (Cloudflare Email Service). Opcional: sem ele, o canal de e-mail fica indisponível. */
  EMAIL?: { send(message: unknown): Promise<unknown> };
  /** Opcionais (secrets): URLs de webhook definidas fora do painel. Têm prioridade sobre as salvas no painel. */
  ALERT_TEAMS_WEBHOOK?: string;
  ALERT_SLACK_WEBHOOK?: string;
  /** Opcional (secret): chave da API do Cert Spotter (sem ela, vale o limite anônimo). */
  CERTSPOTTER_API_KEY?: string;
  /** Opcional (secret): Auth-Key grátis do ThreatFox (abuse.ch), criada em auth.abuse.ch. Sem ela, esse feed é pulado. */
  THREATFOX_API_KEY?: string;
  /** Medidor da invocação atual (injetado em runtime, não é variável de ambiente). */
  METER?: import("./usage").Meter;
  /** Binding R2 (bucket PRIVADO) dos relatórios em PDF, anexos e logo. Opcional: sem ele, os relatórios só são gerados sob demanda. */
  REPORTS?: R2Bucket;
  /** Dias de guarda dos relatórios no R2 (padrão 365). */
  REPORT_RETENTION_DAYS?: string;
  /** Fuso dos relatórios em horas em relação a UTC (padrão -3, horário de Brasília). */
  REPORT_UTC_OFFSET?: string;
  /** minutos para reconhecer incidentes Crítica/Alta antes do escalonamento (padrão 30) */
  SLA_ACK_MINUTES?: string;
  /** Workers AI (opcional): habilita o resumo por IA */
  AI?: { run(model: string, input: unknown): Promise<unknown> };
  AI_MODEL?: string;
  /** Qual provedor de IA usar: "workers-ai" (padrão, grátis até a franquia), "anthropic", "openai" ou "gemini". */
  AI_PROVIDER?: string;
  /** Secrets dos provedores pagos (opcionais). Só o do provedor escolhido em AI_PROVIDER precisa existir. */
  ANTHROPIC_API_KEY?: string;
  OPENAI_API_KEY?: string;
  GEMINI_API_KEY?: string;
  /** Teto diário em US$ de gasto nos provedores pagos (padrão 2.00; só vale para AI_PROVIDER != workers-ai). */
  AI_DAILY_USD_EXTERNAL?: string;
  /** dias de retenção do registro de atividade dos usuários (padrão 180) */
  ACTIVITY_RETENTION_DAYS?: string;
  /** trava da IA (padrões: 8000 Neurons/dia = 80% da franquia gratuita, 100 chamadas/dia, 20 por usuário) */
  AI_DAILY_NEURONS?: string;
  AI_DAILY_CALLS?: string;
  AI_USER_DAILY_CALLS?: string;
  AI_MAX_INPUT_CHARS?: string;
  AI_MAX_OUTPUT_TOKENS?: string;
  /** "true" remove os limites de gasto da IA (só com decisão explícita) */
  AI_UNLIMITED?: string;
  /** token opcional com permissão de leitura de Access/Page Shield e id da conta */
  CF_API_TOKEN_ACCESS?: string;
  CF_ACCOUNT_ID?: string;
  /** habilita o teste de fumaça do WAF (true) */
  ALLOW_PROBES?: string;
  /** Só tem efeito em localhost (wrangler dev). Nunca vale em produção. */
  DEV_BYPASS_ACCESS?: string;
}

export const nowIso = () => new Date().toISOString();
