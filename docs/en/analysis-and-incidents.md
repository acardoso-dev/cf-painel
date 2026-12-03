# Analysis and incidents

[← Back to README.en.md](../../README.en.md)

## Analysis tabs (inspired by the "WB Cloudflare WAF - Hunting & Security" workbook)

| Tab | What it shows |
|---|---|
| Actions and rules | actions per product, most triggered rules, **log**-mode rules that are promotion candidates, **exceptions** (skip/allow) that let attack signals through, challenge effectiveness per host |
| Hunting | **MITRE ATT&CK matrix** (24 techniques by tactic), WAF signals (Attack Score, Bot Score, JA4, leaked credentials), **IP triage by severity** (Critical/High/Medium/Low), payloads, sensitive-file probing, tools by user-agent, brute force and volume spikes |
| IP investigation | crosses all domains: timeline, actions, paths, rules, UAs, techniques, IPs from the same ASN and links to AbuseIPDB/VirusTotal/GreyNoise/Shodan/Radar |
| Origin and performance | **live** query (`httpRequestsAdaptiveGroups`): HTTP status, 52x errors per host, slow paths, cache, TLS, protocol, hosts and countries — depends on the zone plan |
| Ingestion health | collection state per domain, events per hour, errors, configuration |

### Event explorer

The **Event explorer** tab: KQL-style queries over the collected events, for example `action == block and country in (CN, RU) and path contains ".env"`. Operators: `== != contains !contains startswith endswith in !in > >= < <=`, `has` (MITRE technique and hunting signals), `and`, `or`, `not` and parentheses. There are ready-made queries (passes with origin 2xx, low Attack Score that got through, Tor, web shells…), summary by field (count, distinct IPs, % mitigated), histogram, selectable columns, click-to-filter on the table, CSV export and per-zone saved queries (analysts).

SQL injection protection (`src/explorer.ts`): the typed text never becomes SQL. A tokenizer and a parser of its own turn it into a tree; field names and operators come from a closed catalog; every value goes as a bound parameter; `by` and `sort` only accept catalog names; there are limits on size, conditions, list values and nesting; `LIKE` escapes `%`, `_` and `\`.

The hunting engine (`src/hunting.ts`) classifies each event at collection (columns `hunt_flags`, `mitre`, `hunt_match`) from two signal sources: pattern lists over the path, query and user-agent, and the signals computed by the Cloudflare WAF itself (overall/SQLi/XSS/RCE WAF Attack Score, Bot Score, JA4, IP class, leaked credentials and the product that generated the event). Each detection becomes a MITRE ATT&CK technique, shown in a matrix by tactic. Known sources live in the Trusted inventory.

Techniques covered (only those a WAF can observe over HTTP): T1595.001/.002/.003, T1592.002, T1190, T1133, T1078, T1059 (.001/.003/.004/.007), T1105, T1505.003, T1027, T1090.003, T1110 (.001/.003/.004), T1552.001/.005, T1499 and T1499.002.

WAF signals depend on the zone plan. Collection requests all fields and, if the API refuses one, ignores only that one; the Hunting tab shows the coverage of each signal.

> Limitation: events come from GraphQL (`firewallEventsAdaptive`), i.e. only requests that **triggered** some security product. Per-request Attack Score, Bot Score and JA4 require the `http_requests` Logpush (Enterprise).

## Incidents (Microsoft Defender XDR style)

The **Incidents** tab groups correlated events by two criteria, both active:
- **by IP** — an IP with an attack signal (payload, sensitive file, scanner, 2xx response to a suspicious request) or volume above `INCIDENT_MIN_EVENTS` (50);
- **campaign** — same ASN + same tool/user-agent coming from 3+ IPs. IPs in a campaign only get their own incident if Critical/High.

Each incident has: attack story (Sankey graph IP → host → rule → outcome, and a timeline), alerts, assets, evidence with a **verdict** (malicious/suspicious/clean), **status / owner / classification**, comments and an activity history (with the Access email), similar incidents and a ready-to-copy **block rule expression** (the token is read-only). Correlation runs at the start-of-hour collection or with the "Correlate now" button.

Sankeys also in: Overview (country → ASN → host → outcome), Hunting (technique → host → outcome) and Actions and rules (product → action → origin response).

