# Advanced features

[← Back to README.en.md](../../README.en.md)

## Advanced features (automatic activation per plan)

The **Advanced features** tab tests, per zone and every 24 h, each higher-plan feature by querying the matching dimension of `httpRequestsAdaptiveGroups` (minimal query, `limit: 1`). Whatever the zone has purchased is enabled with no code change:

| Feature | Field | Requirement |
|---|---|---|
| WAF Attack Score (overall, class) + coverage gap | `wafAttackScore`, `wafAttackScoreClass` | Business or Enterprise |
| Attack Score SQLi / XSS / RCE | `wafSqliAttackScore`, `wafXssAttackScore`, `wafRceAttackScore` | Enterprise |
| Bot Score, source, verified bots, most automated hosts | `botScore`, `botScoreSrcName`, `verifiedBotCategory` | Bot Management |
| JA4 / JA3 fingerprints | `ja4`, `ja3Hash` | Bot Management |
| Leaked credentials | `leakedCredentialCheckResult` | detection enabled |
| IP class | `clientIPClass` | depending on the plan |

## Logout

**Sign out** button (header and sidebar footer) → `/cdn-cgi/access/logout`, handled by Cloudflare itself: it deletes the application cookie and revokes the Access session. If the session expires, the panel shows a notice to sign in again.

## Free plan limits (built-in safeguards)

The panel measures its own consumption (`meta.rows_read`, `rows_written`, `size_after` of each query) and stores the day's total in `usage_daily`. D1 limits are for the **whole account**, so it uses at most `USAGE_SHARE` (default 70%).

| Resource (Free) | Limit | Safeguard |
|---|---|---|
| D1 rows written | 100k/day | ~4 writes per event (row + indexes) · **economy** mode at 50% (only mitigated/suspicious) · **pause** at 85% · configuration only rewritten when it changes (hash) · 3 indexes removed |
| D1 rows read | 5 million/day | 5-min cache on reports · cost estimate before each report (refuses if it would use >25% of what is left) · reports suspended at 90% · index-only queries |
| D1 size | 500 MB/database | automatic cleanup of the oldest events from 75% down to 65%, never deleting the last `MIN_KEEP_HOURS` · retention by age via index |
| Subrequests | 50 per run | budget of 45 per run, large batches, zone round-robin (what does not fit waits for the next run) |
| CPU | 10 ms per run | at most `MAX_EVENTS_PER_RUN` (1,500) events per run |
| Cron Triggers | 5 per account | uses only 1 |
| API / GraphQL | 1,200 and ~300 req/5 min | ~2 queries per zone every 10 min · traffic tab with 5-min cache |

On the free plan, going over a limit **does not incur charges**: queries fail until 00:00 UTC. The safeguards exist so the panel keeps working. If the account is on Workers Paid, raise the limits in the variables (`D1_*`, `SUBREQUEST_BUDGET`, `MAX_EVENTS_PER_RUN`).

Optional variables (free plan defaults): `D1_READS_PER_DAY`, `D1_WRITES_PER_DAY`, `D1_MAX_DB_MB`, `USAGE_SHARE`, `SUBREQUEST_BUDGET`, `MAX_EVENTS_PER_RUN`, `EVENTS_PAGE_SIZE`, `MAX_LAG_HOURS`, `MIN_KEEP_HOURS`.

## Interface (Kumo)

The panel uses **Kumo** (`@cloudflare/kumo`), Cloudflare's open-source design system (React + Base UI + Tailwind 4), with light/dark theme and `TimeseriesChart` charts (ECharts).

```bash
npm run build      # generates public/ from web/
npm run deploy     # build + wrangler deploy
npm run dev:web    # Vite with hot reload (use together with `npx wrangler dev`)
```

