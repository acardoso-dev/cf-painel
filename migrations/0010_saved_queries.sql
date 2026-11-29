-- Consultas salvas do explorador de eventos.
CREATE TABLE IF NOT EXISTS saved_queries (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  zone_id     TEXT NOT NULL,
  name        TEXT NOT NULL,
  query       TEXT NOT NULL,
  created_by  TEXT,
  created_at  TEXT
);
CREATE INDEX IF NOT EXISTS idx_saved_zone ON saved_queries(zone_id);
