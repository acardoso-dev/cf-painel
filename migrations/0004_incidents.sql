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
