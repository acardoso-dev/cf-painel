-- Schema do D1. Tudo é segregado por zone_id (um domínio = uma zona).

CREATE TABLE IF NOT EXISTS zones (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL,
  status      TEXT,
  plan        TEXT,
  paused      INTEGER,
  account     TEXT,
  synced_at   TEXT
);

CREATE TABLE IF NOT EXISTS zone_settings (
  zone_id     TEXT NOT NULL,
  setting_id  TEXT NOT NULL,
  value       TEXT,           -- JSON
  synced_at   TEXT,
  PRIMARY KEY (zone_id, setting_id)
);

CREATE TABLE IF NOT EXISTS dns_records (
  id          TEXT PRIMARY KEY,
  zone_id     TEXT NOT NULL,
  type        TEXT,
  name        TEXT,
  content     TEXT,
  proxied     INTEGER,
  ttl         INTEGER,
  comment     TEXT,
  modified_on TEXT,
  synced_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_dns_zone ON dns_records(zone_id);

CREATE TABLE IF NOT EXISTS rulesets (
  id           TEXT NOT NULL,
  zone_id      TEXT NOT NULL,
  name         TEXT,
  phase        TEXT,
  kind         TEXT,
  description  TEXT,
  version      TEXT,
  last_updated TEXT,
  synced_at    TEXT,
  PRIMARY KEY (zone_id, id)
);

CREATE TABLE IF NOT EXISTS rules (
  id           TEXT NOT NULL,
  ruleset_id   TEXT NOT NULL,
  zone_id      TEXT NOT NULL,
  phase        TEXT,
  position     INTEGER,
  action       TEXT,
  expression   TEXT,
  description  TEXT,
  enabled      INTEGER,
  ref          TEXT,
  action_parameters TEXT,     -- JSON
  ratelimit    TEXT,          -- JSON
  last_updated TEXT,
  synced_at    TEXT,
  PRIMARY KEY (zone_id, ruleset_id, id)
);
CREATE INDEX IF NOT EXISTS idx_rules_zone ON rules(zone_id);
CREATE INDEX IF NOT EXISTS idx_rules_id ON rules(id);

CREATE TABLE IF NOT EXISTS ip_access_rules (
  id          TEXT PRIMARY KEY,
  zone_id     TEXT NOT NULL,
  mode        TEXT,
  target      TEXT,
  value       TEXT,
  notes       TEXT,
  scope       TEXT,
  modified_on TEXT,
  synced_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_iar_zone ON ip_access_rules(zone_id);

CREATE TABLE IF NOT EXISTS security_events (
  zone_id       TEXT NOT NULL,
  datetime      TEXT NOT NULL,
  ray_name      TEXT,
  action        TEXT,
  source        TEXT,
  rule_id       TEXT,
  ruleset_id    TEXT,
  description   TEXT,
  kind          TEXT,
  match_index   INTEGER,
  client_ip     TEXT,
  client_asn    TEXT,
  client_asn_desc TEXT,
  country       TEXT,
  host          TEXT,
  method        TEXT,
  path          TEXT,
  query         TEXT,
  user_agent    TEXT,
  edge_status   INTEGER,
  origin_status INTEGER,
  sample_interval INTEGER,
  hunt_flags    INTEGER,        -- bitmask do motor de hunting (src/hunting.ts); NULL = ainda não classificado
  mitre         TEXT,           -- técnicas MITRE separadas por vírgula
  hunt_match    TEXT,           -- o que casou (ex.: "path:.env,ua:nuclei")
  attack_score  INTEGER,        -- sinais do WAF (dependem do plano; nulos quando indisponíveis)
  sqli_score    INTEGER,
  xss_score     INTEGER,
  rce_score     INTEGER,
  bot_score     INTEGER,
  ja4           TEXT,
  ip_class      TEXT,
  leaked_cred   TEXT,
  UNIQUE (zone_id, datetime, ray_name, rule_id, source, match_index)
);
CREATE INDEX IF NOT EXISTS idx_ev_zone_dt ON security_events(zone_id, datetime);
CREATE INDEX IF NOT EXISTS idx_ev_ip_dt ON security_events(client_ip, datetime);


CREATE TABLE IF NOT EXISTS sync_state (
  zone_id     TEXT NOT NULL,
  kind        TEXT NOT NULL,   -- 'events' | 'config'
  last_ts     TEXT,            -- último datetime coletado (events)
  last_run    TEXT,
  last_error  TEXT,
  PRIMARY KEY (zone_id, kind)
);

-- 2) Índice parcial: só contém eventos ainda não classificados (normalmente vazio → custo zero).
CREATE INDEX IF NOT EXISTS idx_ev_unclassified ON security_events(zone_id) WHERE hunt_flags IS NULL;

-- 3) Consumo diário medido pelo próprio Worker (meta.rows_read / rows_written / size_after).
CREATE TABLE IF NOT EXISTS usage_daily (
  day           TEXT PRIMARY KEY,    -- YYYY-MM-DD (UTC, mesmo reset do D1)
  rows_read     INTEGER NOT NULL DEFAULT 0,
  rows_written  INTEGER NOT NULL DEFAULT 0,
  d1_queries    INTEGER NOT NULL DEFAULT 0,
  api_calls     INTEGER NOT NULL DEFAULT 0,
  db_size       INTEGER,             -- último size_after visto (bytes)
  events_in     INTEGER NOT NULL DEFAULT 0,
  events_skipped INTEGER NOT NULL DEFAULT 0,
  events_deleted INTEGER NOT NULL DEFAULT 0,
  notes         TEXT,
  updated_at    TEXT
);

-- 4) Eventos ingeridos por zona/dia: permite estimar o custo de leitura de um relatório sem varrer a tabela.
CREATE TABLE IF NOT EXISTS ingest_daily (
  zone_id TEXT NOT NULL,
  day     TEXT NOT NULL,
  events  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (zone_id, day)
);

-- 5) Hash da última configuração gravada: só regrava DNS/regras/settings quando algo mudou.
CREATE TABLE IF NOT EXISTS config_hash (
  zone_id TEXT NOT NULL,
  section TEXT NOT NULL,
  hash    TEXT NOT NULL,
  PRIMARY KEY (zone_id, section)
);

-- Incidentes (estilo Defender XDR) correlacionados a partir dos eventos de segurança.

CREATE TABLE IF NOT EXISTS incidents (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id        TEXT NOT NULL,
  kind           TEXT NOT NULL,          -- 'ip' (um IP atacante) | 'campaign' (mesmo ASN + mesma ferramenta/user-agent, vários IPs)
  corr_key       TEXT NOT NULL,          -- IP, ou "ASN|ferramenta"
  title          TEXT NOT NULL,
  severity       TEXT NOT NULL,          -- Crítica | Alta | Média | Baixa
  status         TEXT NOT NULL DEFAULT 'new',   -- new | active | resolved
  classification TEXT,                   -- true_positive | false_positive | informational
  assigned_to    TEXT,
  first_seen     TEXT NOT NULL,
  last_seen      TEXT NOT NULL,
  events         INTEGER NOT NULL DEFAULT 0,
  mitigated      INTEGER NOT NULL DEFAULT 0,
  not_mitigated  INTEGER NOT NULL DEFAULT 0,
  exposed        INTEGER NOT NULL DEFAULT 0,   -- requisições suspeitas respondidas com 2xx pela origem
  ip_count       INTEGER NOT NULL DEFAULT 1,
  ips_json       TEXT,                   -- até 50 IPs do incidente
  hosts_json     TEXT,                   -- até 20 hosts
  techniques     TEXT,                   -- MITRE, separadas por vírgula
  asn            TEXT,
  asn_desc       TEXT,
  country        TEXT,
  tool           TEXT,                   -- ferramenta/cliente identificado pelo user-agent
  created_at     TEXT NOT NULL,
  updated_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inc_zone_last ON incidents(zone_id, last_seen);
CREATE INDEX IF NOT EXISTS idx_inc_key ON incidents(zone_id, kind, corr_key);

CREATE TABLE IF NOT EXISTS incident_activity (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  at          TEXT NOT NULL,
  actor       TEXT NOT NULL,             -- e-mail do Access ou "sistema"
  type        TEXT NOT NULL,             -- created | updated | status | assign | classification | verdict | comment | reopened
  text        TEXT
);
CREATE INDEX IF NOT EXISTS idx_act_inc ON incident_activity(incident_id, at);

CREATE TABLE IF NOT EXISTS evidence_verdicts (
  incident_id INTEGER NOT NULL,
  entity_type TEXT NOT NULL,             -- ip | uri | ua
  value       TEXT NOT NULL,
  verdict     TEXT NOT NULL,             -- malicious | suspicious | clean
  set_by      TEXT,
  at          TEXT,
  PRIMARY KEY (incident_id, entity_type, value)
);
CREATE TABLE IF NOT EXISTS panel_config (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  updated_by  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at          TEXT NOT NULL,
  actor       TEXT NOT NULL,
  zone_id     TEXT,
  action      TEXT NOT NULL,     -- ex.: ip_rule.create, waf_rule.update, setting.update, dns.update, config.update
  target      TEXT,
  before      TEXT,              -- JSON
  after       TEXT,              -- JSON
  result      TEXT NOT NULL,     -- ok | erro: ...
  incident_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS idx_audit_actor_at ON audit_log(actor, at);

-- Regras de IP criadas pelo painel com validade: o cron remove ao expirar.
CREATE TABLE IF NOT EXISTS ip_rule_expiry (
  zone_id     TEXT NOT NULL,
  rule_id     TEXT NOT NULL,
  expires_at  TEXT NOT NULL,
  created_by  TEXT NOT NULL,
  PRIMARY KEY (zone_id, rule_id)
);
CREATE INDEX IF NOT EXISTS idx_iprx_exp ON ip_rule_expiry(expires_at);
-- Alertas por e-mail, Teams e Slack: configuração e histórico de envio.

CREATE TABLE IF NOT EXISTS alert_config (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  updated_at  TEXT NOT NULL,
  updated_by  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alert_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at          TEXT NOT NULL,
  type        TEXT NOT NULL,      -- incident | write | token | ingest | test
  dedupe_key  TEXT,
  title       TEXT NOT NULL,
  channels    TEXT,               -- ex.: teams:ok | slack:erro: HTTP 404
  result      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alert_log_key ON alert_log(dedupe_key, at);
CREATE INDEX IF NOT EXISTS idx_alert_log_at ON alert_log(at);
-- Drift de configuração, varredura de exposição e monitoramento de certificados (CT).

CREATE TABLE IF NOT EXISTS config_changes (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  at       TEXT NOT NULL,
  zone_id  TEXT NOT NULL,
  section  TEXT NOT NULL,          -- dns | rules | iar | settings
  kind     TEXT NOT NULL,          -- added | changed | removed
  item     TEXT NOT NULL,          -- identificador legível
  before   TEXT,
  after    TEXT,
  via      TEXT NOT NULL           -- painel | externo
);
CREATE INDEX IF NOT EXISTS idx_cfgchg_zone_at ON config_changes(zone_id, at);

CREATE TABLE IF NOT EXISTS exposure_scan (
  zone_id   TEXT PRIMARY KEY,
  last_run  TEXT,
  findings  TEXT,                  -- JSON da varredura ao vivo (CNAME órfão)
  error     TEXT
);

CREATE TABLE IF NOT EXISTS ct_names (
  zone_id    TEXT NOT NULL,
  name       TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  issuer     TEXT,
  not_before TEXT,
  has_dns    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (zone_id, name)
);

CREATE TABLE IF NOT EXISTS ct_state (
  zone_id   TEXT PRIMARY KEY,
  last_id   TEXT,
  complete  INTEGER NOT NULL DEFAULT 0,   -- 1 depois de ler todo o histórico (a partir daí, nome novo gera alerta)
  last_run  TEXT,
  error     TEXT
);

-- 4) Consultas salvas do explorador de eventos.
CREATE TABLE IF NOT EXISTS saved_queries (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id     TEXT NOT NULL,
  name        TEXT NOT NULL,
  query       TEXT NOT NULL,
  created_by  TEXT,
  created_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_saved_zone ON saved_queries(zone_id);

-- Cache das consultas Intel e Radar da Cloudflare (por IP ou ASN), para poupar chamadas à API.
CREATE TABLE IF NOT EXISTS intel_cache (
  kind       TEXT NOT NULL,        -- ip | asn
  key        TEXT NOT NULL,        -- IP normalizado ou número do ASN
  data       TEXT NOT NULL,        -- JSON com o resultado de cada fonte (intel, radar) e erros parciais
  fetched_at TEXT NOT NULL,
  PRIMARY KEY (kind, key)
);

-- Arquivos guardados no R2 (bucket privado): relatórios em PDF, anexos e logo. Só o Worker lê o bucket.
-- zone_id: id da zona ou 'all' (todas as zonas); vazio nos arquivos de aparência.
CREATE TABLE IF NOT EXISTS report_files (
  id          TEXT PRIMARY KEY,
  zone_id     TEXT NOT NULL,
  kind        TEXT NOT NULL,        -- weekly | monthly | logo | artifact
  r2_key      TEXT NOT NULL,
  filename    TEXT NOT NULL,
  mime_type   TEXT NOT NULL,
  size_bytes  INTEGER NOT NULL,
  sha256      TEXT NOT NULL,
  parent_id   TEXT,                 -- anexo: id do relatório
  period_from TEXT,
  period_to   TEXT,
  created_at  TEXT NOT NULL,
  created_by  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rf_kind_at ON report_files(kind, created_at);
CREATE INDEX IF NOT EXISTS idx_rf_zone_at ON report_files(zone_id, created_at);
CREATE INDEX IF NOT EXISTS idx_rf_parent ON report_files(parent_id);

-- ===== Detecção, resposta e SOC =====

-- Watchlist de IOCs (IP, CIDR, ASN, JA4, user-agent, caminho).
CREATE TABLE IF NOT EXISTS iocs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  type       TEXT NOT NULL,            -- ip | asn | ja4 | ua | path
  value      TEXT NOT NULL,
  note       TEXT,
  source     TEXT,                     -- manual | csv | stix
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at TEXT,
  UNIQUE (type, value)
);
CREATE TABLE IF NOT EXISTS ioc_hits (
  ioc_id     INTEGER NOT NULL,
  zone_id    TEXT NOT NULL,
  hits       INTEGER NOT NULL DEFAULT 0,
  first_seen TEXT,
  last_seen  TEXT,
  PRIMARY KEY (ioc_id, zone_id)
);

-- Playbooks: progresso do checklist por incidente.
CREATE TABLE IF NOT EXISTS playbook_progress (
  incident_id INTEGER NOT NULL,
  step_id     TEXT NOT NULL,
  done_by     TEXT,
  done_at     TEXT,
  PRIMARY KEY (incident_id, step_id)
);

-- Aprovação de duas pessoas para ações de risco.
CREATE TABLE IF NOT EXISTS approvals (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id      TEXT,
  action       TEXT NOT NULL,
  summary      TEXT NOT NULL,
  payload      TEXT NOT NULL,          -- JSON da ação a executar
  status       TEXT NOT NULL DEFAULT 'pending',  -- pending | approved | rejected | expired
  requested_by TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  decided_by   TEXT,
  decided_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_appr_status ON approvals(status, requested_at);

-- Teste de fumaça do WAF.
CREATE TABLE IF NOT EXISTS probe_results (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  at        TEXT NOT NULL,
  zone_id   TEXT NOT NULL,
  host      TEXT NOT NULL,
  probe     TEXT NOT NULL,
  status    INTEGER,
  verdict   TEXT NOT NULL,            -- bloqueado | desafio | passou | erro
  run_by    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_probe_zone ON probe_results(zone_id, at);

-- Estado de verificações (anomalias, regras novas do WAF, Page Shield etc.).
CREATE TABLE IF NOT EXISTS detect_state (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Uso da IA (Workers AI): contador diário de chamadas e Neurons, global e por usuário.
CREATE TABLE IF NOT EXISTS ai_usage (
  day     TEXT NOT NULL,
  who     TEXT NOT NULL,              -- e-mail do usuário ou '*' para o total do dia
  calls   INTEGER NOT NULL DEFAULT 0,
  neurons REAL NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, who)
);

-- Uso da IA em provedor externo pago (Anthropic, OpenAI, Gemini): contador diário em US$, separado da
-- franquia grátis do Workers AI acima para não confundir os dois orçamentos. Uma linha por provedor,
-- então trocar de provedor em Configurações do painel não reseta o gasto do provedor anterior.
CREATE TABLE IF NOT EXISTS ai_usage_external (
  day      TEXT NOT NULL,
  who      TEXT NOT NULL,             -- e-mail do usuário ou '*' para o total do dia
  provider TEXT NOT NULL,
  calls    INTEGER NOT NULL DEFAULT 0,
  cost_usd REAL NOT NULL DEFAULT 0,
  blocked  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, who, provider)
);

-- Atividade dos usuários do painel: sessões, telas, consultas, exportações e alterações (sem corpo das requisições).
CREATE TABLE IF NOT EXISTS activity_log (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at      TEXT NOT NULL,
  email   TEXT NOT NULL,
  role    TEXT,
  kind    TEXT NOT NULL,            -- sessao | tela | consulta | exportacao | alteracao | negado
  action  TEXT NOT NULL,
  target  TEXT,
  zone_id TEXT,
  status  INTEGER,
  ip      TEXT,
  country TEXT,
  ua      TEXT
);
CREATE INDEX IF NOT EXISTS idx_act_email_at ON activity_log(email, at);
CREATE INDEX IF NOT EXISTS idx_act_at ON activity_log(at);

-- Inventário confiável (whitelist): IPs, faixas e ASNs da própria organização (SD-WAN, VPN, scanners...).
CREATE TABLE IF NOT EXISTS trusted (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  type       TEXT NOT NULL,            -- ip | cidr | asn
  value      TEXT NOT NULL,
  category   TEXT NOT NULL,            -- SD-WAN, Escritório, VPN, Scanner interno, Monitoramento, Parceiro, Outro
  name       TEXT,
  owner      TEXT,
  mode       TEXT NOT NULL DEFAULT 'skip',   -- skip (não gerar incidente) | downgrade (reduzir severidade)
  expires_at TEXT,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  UNIQUE (type, value)
);

-- Importação de logs do SIEM (CSV do Microsoft Sentinel, tabela Cloudflare_CL) para domínios sem credencial da API.
-- Zona importada = linha em zones com status 'imported' + linha aqui. Nada é coletado da Cloudflare para ela.
-- Remover o lote apaga os eventos dele; remover a zona apaga tudo que tem o zone_id dela.
CREATE TABLE IF NOT EXISTS import_zones (
  zone_id    TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  note       TEXT,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS import_batches (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id       TEXT NOT NULL,
  filename      TEXT,
  rows_total    INTEGER NOT NULL DEFAULT 0,   -- linhas lidas do arquivo para esta zona
  rows_imported INTEGER NOT NULL DEFAULT 0,
  rows_duplicate INTEGER NOT NULL DEFAULT 0,
  rows_skipped  INTEGER NOT NULL DEFAULT 0,   -- inválidas, sem ação ou fora da retenção
  period_from   TEXT,
  period_to     TEXT,
  tz_offset_min INTEGER NOT NULL DEFAULT 0,
  status        TEXT NOT NULL DEFAULT 'open', -- open | done | deleting
  created_at    TEXT NOT NULL,
  created_by    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ib_zone ON import_batches(zone_id);
-- Quais eventos vieram de cada lote (só os realmente inseridos; duplicados continuam do lote que os trouxe primeiro).
CREATE TABLE IF NOT EXISTS import_rays (
  batch_id INTEGER NOT NULL,
  ray_name TEXT NOT NULL,
  datetime TEXT NOT NULL,
  PRIMARY KEY (batch_id, ray_name)
) WITHOUT ROWID;
-- Sessão do painel: expiração absoluta (8 h desde o login no Access) e por ociosidade (30 min sem chamadas).
-- session_start vem do "iat" do token do Access (não muda com reload, só com um login novo); last_seen é
-- atualizado a cada chamada autenticada e usado só para a ociosidade.
CREATE TABLE IF NOT EXISTS user_activity (
  email        TEXT PRIMARY KEY,
  session_start TEXT NOT NULL,
  last_seen    TEXT NOT NULL
);
-- Zonas removidas manualmente do painel (token perdeu acesso aos recursos dela, mesmo que /zones ainda a
-- liste — permissão por recurso é separada da listagem). Impede que a sincronização periódica a traga de
-- volta sozinha; some da lista se o analista "permitir de novo" (apaga a linha daqui).
CREATE TABLE IF NOT EXISTS zone_blocklist (
  zone_id    TEXT PRIMARY KEY,
  name       TEXT,
  reason     TEXT,
  blocked_at TEXT NOT NULL,
  blocked_by TEXT
);
