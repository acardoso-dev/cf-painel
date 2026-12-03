# Development

[← Back to README.en.md](../../README.en.md)

### Development environment with fictitious data

To test or redo the screenshots without touching the real account, run the panel locally with made-up data (`exemplo.com.br` domains, RFC 5737 documentation IPs):

```bash
# 1. local wrangler.toml without the remote bindings (AI, EMAIL), route or Access; .dev.vars with DEV_BYPASS_ACCESS=true and any CF_API_TOKEN
# 2. generate and load the fictitious data into the local D1
npx esbuild scripts/seed-demo.ts --bundle --platform=node --format=esm --outfile=/tmp/seed-demo.mjs
node /tmp/seed-demo.mjs > /tmp/seed-demo.sql
npx wrangler d1 execute cf-waf-panel --local --file=/tmp/seed-demo.sql
npx wrangler dev --local --ip 127.0.0.1
```

`DEV_BYPASS_ACCESS` only works on `localhost`/`127.0.0.1`; never enable it in production. Screens that depend on the Cloudflare API (DNS, rules, origin, NOC) have no real data in this mode.


## Structure

```
scripts/setup.sh   guided setup (asks for confirmation at every step)
wrangler.toml     bindings, cron, vars
schema.sql        D1 tables (everything with zone_id)
shared/en.ts      pt → en dictionary (used by the UI and the Worker)
src/index.ts      entry: fetch (Access + routing) and scheduled (cron)
src/i18n.ts       language of server responses (X-Lang) and alerts
src/access.ts     Cloudflare Access JWT validation (RS256 / JWKS)
src/cf.ts         REST v4 + GraphQL client
src/sync.ts       collection: zones, DNS, rulesets, IP rules, settings, events
src/api.ts        /api/* routes (D1 queries, CSV)
src/reports/      PDF reports: aggregate (D1), analyze (findings), pdf (pdf-lib), index (schedule and email)
src/storage.ts    private R2: store, list, stream, audit and prune files
src/branding.ts   logo (validation) and Google Fonts font for the PDFs
web/              panel code (React + Kumo) → built into public/
web/src/i18n.ts   UI language (PT/EN), formatters and country names
public/           build output (do not edit by hand)
```
