-- Cache das consultas Intel e Radar da Cloudflare (por IP ou ASN), para poupar chamadas à API.

CREATE TABLE IF NOT EXISTS intel_cache (
  kind       TEXT NOT NULL,        -- ip | asn
  key        TEXT NOT NULL,        -- IP normalizado ou número do ASN
  data       TEXT NOT NULL,        -- JSON com o resultado de cada fonte (intel, radar) e erros parciais
  fetched_at TEXT NOT NULL,
  PRIMARY KEY (kind, key)
);
