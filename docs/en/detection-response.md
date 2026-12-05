# Detection and response

[← Back to README.en.md](../../README.en.md)

## Detection and response ("SOC and detection" tab)

Everything below that depends only on already-collected events works with no extra setup. Where the plan, token or a binding does not offer a feature, the screen shows **"Feature missing due to plan"** (or "pending configuration") instead of hiding it.

| Feature | What it does | Depends on |
|---|---|---|
| IOC watchlist | IP/CIDR, ASN, JA4, user-agent and path; imports CSV (`type,value,note`) or STIX; retro-hunt over retained events; cron alert on new events | events only |
| Anomalies | 3x volume per host, country or ASN (24 h vs 24 h) and ASNs never seen on admin paths; `noc` alert | events only |
| WAF rule coverage | zones without the managed ruleset and new rules only in Log/disabled (emergency release); `drift` alert | synced rules |
| Page Shield | third-party scripts, new this week and suspicious | plan with Page Shield |
| Access logins | failures, countries and impossible travel | token with *Access: Audit Logs Read* in `CF_API_TOKEN_ACCESS` (optional) and `CF_ACCOUNT_ID` |
| Decoder | chained URL/base64/hex/entities/`\u`, JWT, user-agent, CIDR; also in event details | local |
| MITRE map | heatmap per tactic and ATT&CK Navigator layer export | events only |
| Impact simulation | in the IP rule dialog, on the incident and in Tools: what the condition would catch over 7 days | events only |
| SOC metrics | MTTD, MTTA, MTTR, incidents by severity and age; escalation if Critical/High stays unacknowledged after `SLA_ACK_MINUTES` (default 30) | incidents only |
| Playbooks | containment/eradication/recovery checklist per incident with saved progress | incidents only |
| Evidence and incident report | NDJSON snapshot with SHA-256 in R2 (manual and on resolution) and incident PDF (timeline, IOCs, MITRE, actions, recommendations) | R2 bucket (`REPORTS`) |
| AI summary | suggestion with emails and IPs masked; Workers AI (default, free) or Anthropic/OpenAI/Gemini | uncomment `[ai]` in `wrangler.toml`, or switch the provider under Panel settings → AI |
| WAF smoke test | harmless probes (XSS, SQLi, traversal, `.env`, scanner UA) against proxied hosts; analysts only, one run per zone every 10 min | `ALLOW_PROBES=true` |

Smoke test note: subrequests from a Worker to its own zone may not go through the WAF; treat "passed" as an indication and confirm with an external test.

## Team: approving users and seeing what each one did

1. **Approve entry:** in Cloudflare Zero Trust, add the person (or IdP group) to the panel application's *Allow* policy. Without it they cannot reach the panel.
2. **Set the role:** in *Panel settings → Access* (or `ANALYSTS` in `wrangler.toml`), list the analysts (email, `@domain.com` or `group:<group>`). Anyone who gets in through Access and is not on the list is a **viewer**. With an empty list and editing off, everyone becomes an analyst; with `ALLOW_WRITE="true"` an empty list makes everyone a viewer. Always fill it with explicit emails.
3. **Limit domains:** `ZONE_ACL` sets each person's or group's zones.
4. **Follow up:** in *Panel settings → User activity* (analysts with access to all zones) there is the list of users (role, last access, country, counts) and the action timeline, filterable by user, type and period, with CSV export.

What is recorded (`activity_log`): panel **access** (one line per 8 h), **screens** opened, **queries** (IP investigation, event explorer), **exports** (CSV, PDF, downloads, MITRE layer), **changes** (every state-changing request, with the normalized path and no body) and **denied** (403). Source IP, country and user-agent are also kept. Request and response bodies are not stored, and screens/queries repeated within 10 min become one line. Retention is 180 days (`ACTIVITY_RETENTION_DAYS`). Changes made in Cloudflare keep their before/after in the **Audit** tab, and Access login history stays in the Zero Trust logs.

## Trusted inventory (whitelist)

![Trusted inventory](../img/inventario-confiavel.png)

The **Trusted inventory** tab (*Detection and response* group) holds your own organization's IPs, CIDR ranges (IPv4, /16 or narrower) and ASNs: SD-WAN, offices, VPN, internal scanners, monitoring and partners. Each entry has a category, name, owner, optional expiry and an **action on match**:

- *Do not create incident*: the source is dropped from correlation (events stay stored and searchable).
- *Tag and lower severity*: the incident still exists, but is kept out of campaigns and set to Low severity.

Active entries get a green `✓ category` badge next to the IP in WAF events, Explorer, Kanban, IP investigation and incidents. The server **refuses to block or challenge** an IP, range or ASN in the inventory (the rule dialog warns first). Create, edit and delete go to the audit log. CSV import/export (`valor,categoria,nome,dono,modo,validade`); only analysts with access to all zones can change it.

## Targets found

![Targets found](../img/alvos-encontrados.png)

Automated scans rarely hit a page that exists. Under **Investigation → Targets found** the panel shows attack sources whose request to a path **was answered with 2xx by the origin**, which may indicate they know the site or the infrastructure:

- **Sources that hit paths:** IP, number of specific paths, hits, attempts, hit rate and accesses to protected paths (401/403). *Strong indication* = 3 or more distinct specific paths.
- **Specific paths hit:** host and path, sorted by how many different IPs reached them.
- **Hosts and subdomains touched:** attempts, hits, protected and non-existent (404/410).

It does not burden the database: it only reads the security events the panel already stores (no new table, collection or call; 4 cached aggregate queries plus the D1 quota guard) and **does not use legitimate user traffic**. It ignores scanner-list paths (`.env`, `wp-login.php`...) and trivial pages (`/`, `robots.txt`), and leaves out Trusted inventory sources (IPs and ASNs; CIDR ranges only in the IP list). Limits: events are sampled, and if the WAF blocked before reaching the origin there is no way to know whether the path exists.

## Incident kanban

In **Incidents**, the **Kanban** button shows the New / In progress / Resolved board (the choice is remembered in the browser). Drag a card to change its status: it follows the mouse, the target column lights up and on drop it slides into place (Esc cancels; or use the card's "Move to" selector). The move is logged on the incident timeline. Dropping on *Resolved* asks for the classification and, with R2 configured, preserves the evidence. Critical/High cards unacknowledged beyond `SLA_ACK_MINUTES` show their age in red. Only analysts can move cards; resolved cards are shown for 7 days.

## AI summary: provider, spending guard and counter

`[ai]` is enabled in `wrangler.toml`, using **Workers AI** by default — free up to its allocation (10,000 Neurons per day, resetting at 00:00 UTC). The guard is **on by default** and never lets the panel exceed it:

| Variable (`[vars]`) | Default | Effect |
|---|---|---|
| `AI_DAILY_NEURONS` | 8000 (max 10000) | daily Neuron cap (Workers AI only); the call is refused if the estimate would exceed it |
| `AI_DAILY_USD_EXTERNAL` | 2.00 | daily US$ cap for a paid provider (Anthropic/OpenAI/Gemini), separate from the free allocation above |
| `AI_DAILY_CALLS` | 100 | total calls per day, any provider |
| `AI_USER_DAILY_CALLS` | 20 | calls per day per user |
| `AI_MAX_INPUT_CHARS` / `AI_MAX_OUTPUT_TOKENS` | 4000 / 300 | size of the text sent and of the answer |
| `AI_UNLIMITED` | (empty) | `"true"` removes all limits; only use it if you accept paying above the free allocation/cap |

The "AI summary" section (and **Panel settings → AI**) shows the provider and model in use, the day's usage (Neurons or US$, depending on the provider) and blocks, and an alert is sent at 80% of the cap. The counter belongs to the panel; the allocation/cap applies to the whole account.

### Using Claude, Gemini or OpenAI instead of Workers AI

Under **Panel settings → AI**, switch "AI provider" to `anthropic`, `openai` or `gemini` and, optionally, fill in "Model" with the exact model name (empty uses a suggestion: `claude-haiku-4-5`, `gpt-4o-mini` or `gemini-2.0-flash`). This only works once the matching secret is set (never in `wrangler.toml`, always as a secret):

```
npx wrangler secret put ANTHROPIC_API_KEY
npx wrangler secret put OPENAI_API_KEY
npx wrangler secret put GEMINI_API_KEY
```

The same screen shows whether the chosen provider's secret is already set. Switching providers does not touch the spend already counted for the others — each paid provider has its own daily counter.

## Import SIEM logs (CSV)

![CSV import: preview](../img/importar-csv-previa.png)

For domains where you have no API credential, **Panel → Import SIEM CSV** loads the CSV exported from Microsoft Sentinel (`Cloudflare_CL` table, legacy Cloudflare connector). The browser reads the file, shows a preview (rows, domains, period, actions, ignored rows and why) and sends only the columns in use, in blocks. Pick the **time zone** the SIEM uses to show dates (default: Brasília, UTC-3).

- **Where the data lives:** in the same D1 `security_events` table, so Overview, Events, Hunting, Targets, Explorer, Map and Reports work for the imported zone. Whatever depends on the Cloudflare API (DNS, rules, settings, posture, exposure, NOC, origin and performance, automatic collection and editing) is hidden and refused by the server; no Cloudflare call is ever made with an imported zone id.
- **No duplicates:** re-uploading the same file (or an overlapping one) does not repeat events (key: zone + time + RayID + rule).
- **Add and remove:** each file becomes a **batch**; **Remove batch** deletes only the events it brought. **Remove zone** deletes everything carrying the zone id (events, batches, incidents and attachments, reports in D1 and R2, settings). The audit log is kept. You can also rename the zone and create an empty zone.
- **Privacy:** e-mails, OAuth codes, `state`, tokens and similar values in the query string are replaced by `***` before storing. Every import and removal is audited.
- **Limits:** the CSV has one row per request, with the deciding rule (not one row per evaluated rule) and fewer signals than the API; rows without a security action are ignored unless you tick the option. Events older than `RETENTION_DAYS` are ignored, and imported ones follow retention and size pruning like any event. A large import spends the daily D1 write quota (the panel pauses and waits when it runs out). Imported zones raise no incidents or automatic alerts.
- **Database update:** the three new tables (`import_zones`, `import_batches`, `import_rays`) are created with `npm run db:init` before deploying (idempotent).

![CSV import: zones and batches](../img/importar-csv-lotes.png)

![Imported zone](../img/zona-importada.png)

![Imported zone: WAF events](../img/zona-importada-eventos.png)

## Posture, exposure, NOC and account audit

- **Posture** (per-zone tab): checklist with a grade (TLS, WAF, DNS, SPF/DMARC, origin), exposure findings and configuration changes. A change made outside the panel raises a `drift` alert.
- **Exposure**: origin IP in records without proxy, SPF or MX; orphan CNAME (Cloudflare DNS-over-HTTPS); new names in Certificate Transparency (Cert Spotter; optional secret `CERTSPOTTER_API_KEY`). Daily scan at 07:00 UTC.
- **Login and NOC**: credential stuffing, brute force, traffic spike and 5xx (GraphQL Analytics; needs Analytics Read). Checked every hour.
- **Cloudflare audit** (Settings): account audit log; needs a token with Account Settings: Read. Token, member, MFA and billing actions raise a `cfaudit` alert.

