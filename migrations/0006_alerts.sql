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
