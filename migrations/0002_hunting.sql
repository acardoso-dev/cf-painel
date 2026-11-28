-- Migração para bancos criados antes do motor de hunting.
ALTER TABLE security_events ADD COLUMN hunt_flags INTEGER;
ALTER TABLE security_events ADD COLUMN mitre TEXT;
ALTER TABLE security_events ADD COLUMN hunt_match TEXT;
CREATE INDEX IF NOT EXISTS idx_ev_ip_dt ON security_events(client_ip, datetime);
CREATE INDEX IF NOT EXISTS idx_ev_hunt ON security_events(zone_id, hunt_flags);
