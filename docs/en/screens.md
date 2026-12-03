# Screens

[← Back to README.en.md](../../README.en.md)

Screenshots with fictional data (domain `exemplo.com.br`), taken in the Portuguese UI. Modules sit in the sidebar, in three groups.

### Monitoring

**Global search**: the box at the top of the sidebar looks for IP, ASN, path, host, rule, Ray ID, user agent and country across all domains (Enter). Results show which domains it appeared in, the latest events and related incidents; clicking opens the domain already filtered. With a result on screen, "Ask AI about this result" takes a free-text question (e.g. "does this look like a brute-force attack?") and answers from only what the search found — using the same provider and spending guard configured under [Detection and response](detection-response.md).

![Global search](../img/busca-global.png)

![Global search: destination](../img/busca-global-destino.png)

**New prototypes** (details and plans in [docs/roadmap-evolucao.md](docs/roadmap-evolucao.md), written in Portuguese):

- **Bulk block** of an incident's IPs, with preview, expiry and audit.
- **IP reputation** (Tor, cloud, VPN) in the incident table and IP investigation.
- **Baseline**: flags when the last 3 hours are far above the same hours over the previous 14 days.
- **SLA alert**: severe incident with no owner past the target.
- **Previous-period comparison** in the executive summary and per-domain ingest lag in Ingest health.
- **Tests**: `npm test`.

![Bulk block](../img/bloqueio-em-lote.png)

![Baseline](../img/linha-de-base.png)

![Executive summary with comparison](../img/resumo-comparativo.png)


**Table filters**: tables get Sentinel-style chips ("Field: Any ✕") with multi-value selection, list search and "Add filter". In WAF events the filter runs on the server (action, service, country, host, method); in the other tables it applies to columns with few repeated values.


**Overview**: events by period, action, service, top IPs, rules, countries, ASNs and the origin → target → outcome flow. Clicking an item filters the events.

![Overview](../img/visao-geral.png)

**Incidents**: queue of incidents correlated by IP, with severity, status and classification.

![Incidents](../img/incidentes.png)

**Incidents: Kanban**: New / In progress / Resolved board; drag a card to change its status.

![Incidents: Kanban](../img/kanban.png)

**Incident detail**: attack story, MITRE ATT&CK, alerts, assets, evidence and similar incidents.

![Incident detail](../img/incidente-detalhe.png)

**WAF events**: search, filters, per-event detail and CSV export.

![WAF events](../img/eventos.png)

**Timeline**: chronology of events with histogram, filterable by IP, ASN and action.

![Timeline](../img/timeline.png)

**World map**: origin of traffic and threats by country, with a selectable metric.

![World map](../img/mapa.png)

**Attack graph**: ASN → IP → event (action and rule) → host and path, full width. It starts collapsed (origins only): click a node to expand its children; "Expand all" and "Collapse all" are in the toolbar.

![Attack graph](../img/grafo.png)

**Reports**: Weekly and monthly PDF reports with manual generation, history and e-mail delivery.

![Reports](../img/relatorios.png)

**SOC and detection**: Detection rules, alerts and what each one found in the collected events.

![SOC and detection](../img/soc.png)

### Investigation

**Actions and rules**: what each WAF service and rule did, with actions, passes and hits.

![Actions and rules](../img/acoes.png)

**Hunting**: MITRE techniques, bursts, login attempts, sensitive paths and scan tools.

![Hunting](../img/hunting.png)

**Event explorer**: KQL-style queries, per-field summary, histogram, saved queries and CSV export.

![Event explorer](../img/explorador.png)

**IP investigation**: IP profile across all domains, with ASN, rules, paths, techniques and a shortcut to block.

![IP investigation](../img/investigacao-ip.png)

**Advanced features**: Attack Score, bots, JA3/JA4 and leaked credentials, enabled according to the zone plan.

![Advanced features](../img/avancados.png)

### Protection and infrastructure

**Origin and performance**: live traffic (GraphQL): status per hour, cache, TLS, 52x errors and slow paths.

![Origin and performance](../img/origem.png)

**Login and NOC**: credential stuffing, brute force, traffic spike and 5xx. The "Create rule" button opens the WAF rule creator already filled in.

![Login and NOC](../img/noc.png)

**Rules configuration**: custom, managed and rate limiting rules, with field-based rule creation.

![Rules configuration](../img/regras.png)

**DNS**: records, highlighting proxied and DNS only.

![DNS](../img/dns.png)

**Zone settings**: SSL/TLS, minimum TLS, HSTS, security level and other adjustments.

![Zone settings](../img/configuracoes-zona.png)

**Posture: checklist**: grade and checklist for TLS, WAF, DNS, SPF/DMARC and origin.

![Posture: checklist](../img/postura-checklist.png)

**Posture: exposure**: exposed origin IP, orphan CNAME and Certificate Transparency.

![Posture: exposure](../img/postura-exposicao.png)

**Posture: changes**: configuration changes, with who made them (panel or external).

![Posture: changes](../img/postura-mudancas.png)

**Ingestion health**: collection per zone, D1 quotas and ingestion mode. When the token loses access to a zone's resources (DNS, rules, settings start returning 401/403, even if `/zones` still lists it), its row shows an "error" status with a "Remove zone" button: it deletes everything in D1 that belongs to that zone (events, DNS, rules, incidents, reports and files) and blocks the id so periodic sync won't bring it back on its own. The zone can be allowed again afterward, in the "Manually removed zones" list right below the table.

![Ingestion health](../img/saude.png)

### Panel settings

**Hunting and incidents**: thresholds of the hunting engine and of correlation.

![Hunting and incidents](../img/painel-hunting.png)

**Data**: retention, backfill and usage limits.

![Data](../img/painel-dados.png)

**Access**: released zones, roles and the allowed-IP list.

![Access](../img/painel-acesso.png)

**Alerts**: email, Teams and Slack, with event types, minimum severity and alert language.

![Alerts](../img/alertas.png)

**Cloudflare editing**: state of the read and write tokens and how to turn editing on.

![Cloudflare editing](../img/painel-edicao.png)

**Audit**: every change made through the panel, with who made it and the result.

![Audit](../img/painel-auditoria.png)

**Report appearance**: Logo, colors and font used in the PDF.

![Report appearance](../img/painel-aparencia.png)

**User activity**: Who accessed, what they did and when, with filters and CSV export.

![User activity](../img/painel-atividade.png)

**Cloudflare audit**: Cloudflare account audit log (needs Account Settings: Read).

![Cloudflare audit](../img/audit-cloudflare.png)

**API (use by code)**: endpoint documentation with examples.

![API (use by code)](../img/api-docs.png)

**Light theme**: the panel follows the light or dark theme.

![Light theme](../img/tema-claro.png)

![Dark theme](../img/tema-escuro.png)

## Intel and Radar (IP and ASN enrichment)

In the Investigation tab, the "Cloudflare Intel and Radar" card queries on demand (Enrich button) the risk type, country, organization and estimated users of the IP and the ASN. It uses the Intel API (per account) and the Radar API. Each source fails on its own without taking down the other, and the result is cached in D1 for 24 h.

- Token: read on Intel and Radar (Analysis and records).
- Routes: `GET /api/intel/ip/:ip` and `GET /api/intel/asn/:asn` (`?refresh=1` forces a new lookup). They require the analyst role.

