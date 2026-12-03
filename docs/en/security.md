# Security

[← Back to README.en.md](../../README.en.md)

- **Authentication:** Cloudflare Access in front and the Worker revalidates the JWT (RS256, `aud`, `iss`, `exp`) on every request, including static files. Fails closed without `ACCESS_AUD`.
- **Roles:** *analyst* syncs, correlates, triages and gives verdicts; *reader* only queries. The Worker refuses (403) what the role does not allow, and the UI hides those buttons.
- **Zones per user:** `ZONE_ACL` limits zones, incidents, IP investigation and the response cache (the cache key includes the profile). Groups come from `/cdn-cgi/access/get-identity`.
- **Manual actions:** at most one manual sync or correlation every 5 min per user; automatic collection is not affected.
- **Errors:** 5xx responses carry only a reference (ray id); the detail stays in the Worker log.
- **CSRF / browser:** writing requires `X-Requested-With: panel`; strict CSP, `frame-ancestors 'none'`, nosniff, `no-referrer`.
- **Token:** read-only and limited to the zones. Store only as the secret `CF_API_TOKEN`; never in a versioned file.

## Important notes

- **Sampled data**: the `firewallEventsAdaptive` dataset (the same as the *Security Events* screen) can be sampled at high volumes. The `sample_interval` field appears in the event detail. For forensics with a 100% complete log, the source remains Logpush/Sentinel.
- **Limits**: the Worker reads the zone limits from the API (`maxDuration`, `maxPageSize`, `notOlderThan`) and adjusts to them. With many domains or high volume, use **Workers Paid**, because the Free plan has low CPU and subrequest limits.
- **Fields**: if an extended GraphQL field (host, method, status, ruleset) does not exist for your plan, collection automatically falls back to the basic set and logs a warning.
- **Local development**: copy `.dev.vars.example` to `.dev.vars`. The Access bypass only works on `localhost`.
- **Logs**: `npx wrangler tail` or Workers → Observability.

