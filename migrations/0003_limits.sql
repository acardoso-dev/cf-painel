-- Proteção dos limites do plano gratuito (D1/Workers).

-- 1) Menos índices = menos "rows written" por evento inserido.
--    Todas as consultas filtram por zone_id + datetime (idx_ev_zone_dt) ou por IP (idx_ev_ip_dt).
DROP INDEX IF EXISTS idx_ev_zone_ip;
DROP INDEX IF EXISTS idx_ev_zone_action;
DROP INDEX IF EXISTS idx_ev_hunt;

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

-- 6) Carga inicial do contador diário a partir dos eventos já guardados (varredura única).
INSERT OR IGNORE INTO ingest_daily (zone_id, day, events)
  SELECT zone_id, substr(datetime, 1, 10), COUNT(*) FROM security_events GROUP BY 1, 2;
