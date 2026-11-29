-- Sinais calculados pelo WAF da Cloudflare, guardados por evento para o hunting (MITRE ATT&CK).
-- Dependem do plano da zona: onde o campo não existe, a coluna fica nula.
ALTER TABLE security_events ADD COLUMN attack_score INTEGER;   -- WAF Attack Score geral (1–99; menor = mais provável ataque)
ALTER TABLE security_events ADD COLUMN sqli_score   INTEGER;
ALTER TABLE security_events ADD COLUMN xss_score    INTEGER;
ALTER TABLE security_events ADD COLUMN rce_score    INTEGER;
ALTER TABLE security_events ADD COLUMN bot_score    INTEGER;   -- Bot Management (1–99; menor = mais provável bot)
ALTER TABLE security_events ADD COLUMN ja4          TEXT;      -- impressão TLS do cliente
ALTER TABLE security_events ADD COLUMN ip_class     TEXT;      -- clean, tor, scan, badHost, searchEngine...
ALTER TABLE security_events ADD COLUMN leaked_cred  TEXT;      -- resultado da checagem de credenciais vazadas

-- Reclassifica o histórico com as regras novas (o backfill roda a cada coleta, 500 por vez).
UPDATE security_events SET hunt_flags = NULL, mitre = NULL, hunt_match = NULL;
