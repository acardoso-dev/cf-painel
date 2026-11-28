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
