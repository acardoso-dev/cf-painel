-- Configurações editáveis pelo painel + trilha de auditoria das alterações na Cloudflare.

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
