# Panel settings

[← Back to README.en.md](../../README.en.md)

Sidebar **Panel → Panel settings** (analysts only). Values are stored in D1 and take priority over `wrangler.toml` (they apply within 1 min, no deploy):

| Tab | What it edits |
|---|---|
| Hunting and incidents | Minimum events for a volume incident |
| Data | Event retention (7 to 365 days) |
| Access | Analysts and zones per user/group (`ZONE_ACL`). Requires seeing all zones; the analyst list must include whoever saves |
| Cloudflare editing | Editing state and the required token permissions |
| Audit | Every change: who, when, before, after and result |

"Back to wrangler.toml" deletes the value saved in the panel.

## Alerts (email, Teams and Slack)

Under **Panel settings → Alerts**. Types: new incident (configurable minimum severity), change made through the panel (includes access and the alert configuration itself), Cloudflare token about to expire, and stopped collection. There is a limit of 40 alerts per hour and the same incident or zone does not repeat. The **alert language** (Portuguese or English) is set on the same screen.

- **Teams:** *Workflows* (Power Automate) webhook. Office 365 connectors were retired.
- **Slack:** Incoming Webhook (`https://hooks.slack.com/services/…`).
- **Email:** Cloudflare Email Service. Uncomment `[[send_email]]` in `wrangler.toml`; on the Free plan it only sends to addresses verified in Email Routing.
- Webhook URLs are credentials: the panel only shows the host and the end. Prefer setting them as secrets (`wrangler secret put ALERT_TEAMS_WEBHOOK` and `ALERT_SLACK_WEBHOOK`), which take priority and do not sit in D1.

## Executive summary (tab and first PDF page)

![Executive summary](../img/resumo-executivo.png)

The **Executive summary** tab (first in the Monitoring menu) is a view for non-technical readers, in plain language: **overall status** (under control, attention or critical), four numbers (attack attempts, % blocked automatically, incidents for the team and time to first response against the `SLA_ACK_MINUTES` target), a daily chart, where attempts come from, **"what deserves attention"** with the suggested action, and the health of each domain. It switches between 7 and 30 days.

The same summary is the **first page of the PDF report** (the technical section starts on the next page), so the weekly e-mail already carries it:

![Report first page](../img/relatorio-pagina-1.png)

How it is decided: *critical* if automatic protection is below 85% or a critical incident is open; *attention* if there is an incident past the target, suspicious attempts that reached the site, an origin reachable without the WAF, a domain with posture below 70 or sources that hit real pages (Targets found tab); otherwise *under control*. It collects nothing new: it reuses the stored events and the incident metrics.

## Weekly and monthly reports (PDF)

**Reports** tab (Monitoring menu). The PDF is generated inside the Worker (pdf-lib) from a JSON model, in the language selected in the panel.

- **Part 1, Executive Summary (1 page):** events analyzed, mitigated, monitored (Log) and suspicious-not-blocked, with change against the previous period of the same length; automatic protection efficacy index; 3 to 5 top open risks with business impact; action plan by deadline (short term: WAF/edge; medium term: code/infrastructure) with owners (SecOps, Dev, Infra).
- **Part 2, Technical Topics (starts on a new page):** distribution by category (SQLi, XSS, RCE, Path Traversal, SSRF, bots/scraping, brute force, API anomalies/rate limit), routes, countries, ASNs and daily trend; diagnosis of what was not mitigated, by reason (rule in Log, exception, solved challenge, false negative/evasion, outside WAF scope, exposed origin); sanitized evidence; recommendations by layer (WAF/edge and application/infrastructure); a Severity × Exposure × Effort prioritization table with a validation criterion.
- **Header and footer:** title (Weekly/Monthly), exact period, generation date and "Page X of Y". Tokens, passwords, cookies, emails and document numbers are masked; routes are normalized (ids become markers) and query strings show parameter names only.
- **Period:** closed (previous Monday-to-Sunday week; previous calendar month) or rolling (7/30 days up to now), in the `REPORT_UTC_OFFSET` time zone (default `-3`).
- **On demand:** `GET /api/reports/pdf?kind=weekly|monthly&zone=<id|all>&mode=closed|rolling[&end=YYYY-MM-DD]` (PDF) and `GET /api/reports/preview` (JSON). One report every 30 s per user; it respects the zone ACL and the D1 quota guard.
- **Scheduled:** the existing cron sends the weekly report on Monday and the monthly report on the 1st business day (Monday to Friday, no holiday calendar), from 08:00 local, as a PDF attachment covering all zones. Switch it on or off in the tab (only users who see all zones can change it); it uses the `EMAIL` binding and the sender from the Alerts tab; without its own recipients it uses the alert recipients. Each delivery goes into the alert log and is not repeated.
- Numbers are **security events sampled by the WAF**, not total requests. Direct origin exposure comes from unproxied DNS records, and BOLA/IDOR shows up only as an indication to confirm by testing.
- Email delivery with an attachment needs Email Sending (Workers Paid plan); the message is capped at 5 MiB.

### Reports in R2, logo and font

Optional but recommended: with the `REPORTS` binding, every generated report (on demand or scheduled) is stored in a **private R2** bucket, together with two CSV attachments (masked evidence and the prioritization table). The list appears in the **Reports** tab.

```bash
npx wrangler r2 bucket create waf-reports-artifacts      # no public domain and no r2.dev
# wrangler.toml:
#   [[r2_buckets]]
#   binding = "REPORTS"
#   bucket_name = "waf-reports-artifacts"
npx wrangler d1 execute cf-waf-panel --remote --file=schema.sql   # creates the report_files table (idempotent)
```

- **Nothing is public.** Only the Worker reads the bucket. Files are served by `GET /api/reports/:id/download`, `GET /api/artifacts/:id/download` and `GET /api/settings/logo`, streamed with `X-Content-Type-Options: nosniff`, `Content-Disposition` and `Cache-Control: private, no-store`. Every request goes through Access, the role (viewer/analyst) and the zone scope (`ZONE_ACL`); a missing file and an out-of-scope file get the same 404. An "all zones" report generated by a user with restricted scope is not stored.
- **Keys:** `reports/weekly/{zone|all}/{YYYY-MM-DD}_{id}.pdf`, `reports/monthly/{zone|all}/{YYYY-MM}_{id}.pdf`, `artifacts/{id}/{file}`, `branding/logo_{hash}.{ext}`. The metadata (kind, key, MIME, size, SHA-256, period, author) lives in the D1 table `report_files`.
- **Retention:** 365 days (`REPORT_RETENTION_DAYS`); cleanup runs with the schedule.
- **Audit:** generation, download and deletion go to the audit log (`report.generate`, `report.download`, `report.delete`) without raising an alert; logo and font changes are `config.branding_logo` and `config.branding_font`.
- **Logo** (Panel settings → Report appearance): PNG or JPEG only, up to 2 MB, checked by the file's first bytes and tested by embedding it in a PDF. SVG and WEBP are not accepted. It goes on the PDF cover, in a white box.
- **Font:** only the Google Fonts family name is saved (suggested list or any other name, validated against Google). The Worker downloads the TTFs (weights 400 and 700) when generating the PDF and caches them in R2 (or the Cache API, without R2); no font is bundled. If the download fails, the PDF comes out in Helvetica. The CSP allows only `fonts.googleapis.com` (style) and `fonts.gstatic.com` (font), for the preview on screen.
- Without the binding everything still works: the PDF is generated and downloaded on the spot, with no list and no custom logo.
- An embedded font costs more CPU than Helvetica: on the Free plan it may exceed the 10 ms limit; use Workers Paid.

