# Setup

[← Back to README.en.md](../../README.en.md)

## Guided setup (one command)

To install without memorizing the steps, use the assistant. It **does nothing without your confirmation**: every step shows the command and the changes (with a `wrangler.toml` *diff*) and waits for a "y".

```bash
git clone https://github.com/acardoso-dev/cf-painel.git && cd cf-painel
./scripts/setup.sh              # full assistant
./scripts/setup.sh --dry-run    # only shows what it would do, runs and writes nothing
SETUP_LANG=en ./scripts/setup.sh   # in English
```

What it walks you through, in order: requirements (Node 20+) → dependencies → `wrangler` login → **Cloudflare Access** details (team domain, AUD and hostname) → **D1** database (creates it and writes the `database_id`) → tables (`schema.sql`, idempotent) → optional: **R2** for reports (private bucket + `REPORTS` binding) and the **email** binding → **deploy** → `CF_API_TOKEN` secret → check that the hostname asks for an Access login.

- **Safety:** the panel is not deployed until you confirm the hostname is protected by an Access application, and the end checks whether the address answers without a login (a `200` becomes a warning). The API token is typed straight into `wrangler secret put`: the script never sees or stores it.
- **Safe to repeat:** each step detects what is already done and skips it (database created, R2 enabled, etc.). `wrangler.toml` is copied to `wrangler.toml.bak-<date>` before every change.
- **Before running:** create the Access application (Zero Trust → Access → Applications → Self-hosted) for the hostname and have the read token ready (section 1). The script reminds you at step 4.
- If you prefer the manual walkthrough, follow section 2 below; the result is the same.

## 1. Token to request from the administrators

**My Profile → API Tokens → Create Custom Token**. All permissions are read-only:

| Type | Permission | Level |
|---|---|---|
| Zone | Zone | Read |
| Zone | DNS | Read |
| Zone | Analytics | Read |
| Zone | Firewall Services | Read |
| Zone | Zone WAF | Read |
| Zone | Zone Settings | Read |
| Zone | Config Rules / Transform Rules / Dynamic URL Redirects | Read *(optional, to see those rulesets)* |

- **Zone Resources**: *Include → Specific zone* → only the domains you should see. **This is where segregation happens.**
- **Client IP filtering**: leave empty. The Worker has no fixed egress IP.
- **TTL**: set an expiry date (e.g. 90 days) and agree on rotation.
- Ask for the token to be sent over a secure channel (password vault, not email or chat).

If the token lacks any of the permissions, the panel keeps working and shows the error for the missing part in the zone header.

## 2. Deploy (on your account)

```bash
npm install
npx wrangler login

# D1 database
npx wrangler d1 create cf-waf-panel        # copy the database_id into wrangler.toml
npm run db:init                            # creates the tables (remote)

# Token (stored as an encrypted secret)
npx wrangler secret put CF_API_TOKEN

npm run deploy
```

`schema.sql` is the only database definition and is idempotent (`CREATE ... IF NOT EXISTS`), so `npm run db:init` can be repeated. The project keeps no migrations: if a future version changes columns of an existing table, the `ALTER TABLE` is applied by hand to your database and recorded in the commit.


## 3. Cloudflare Access (required)

1. **Zero Trust → Access → Applications → Add → Self-hosted**.
2. Domain: the Worker's (`cf-waf-panel.<your-account>.workers.dev` or the custom domain you set in `[[routes]]`).
3. Policy: *Allow* → Emails / IdP group (e.g. only the security team). Require MFA if you like.
4. Copy the **Application Audience (AUD) Tag** and the **team domain** (`<team>.cloudflareaccess.com`) into `wrangler.toml` (`ACCESS_AUD`, `ACCESS_TEAM_DOMAIN`) and run `npm run deploy` again.

The Worker **validates the Access JWT signature** on every request, including HTML, JS and CSS (`run_worker_first = true`). If `ACCESS_AUD` is not set, it **denies everything**, i.e. it fails closed.

> With a custom domain, keep `workers_dev = false` (this repository's default) so a second URL is not left published.

## 4. First load

- Click **⟳ Sync all** in the panel, or wait for the cron.
- On the first collection of each zone, the panel fetches `BACKFILL_HOURS` (default 72 h, max ~720 h). Cloudflare keeps these events for about 31 days. From then on, the history stays in your D1 up to `RETENTION_DAYS` (default 90).

## Variables (`wrangler.toml`)

| Variable | Use |
|---|---|
| `ACCESS_TEAM_DOMAIN` | `<team>.cloudflareaccess.com` |
| `ACCESS_AUD` | Access application AUD tag |
| `ALLOWED_ZONES` | Optional list of domains (comma-separated). Restricts further what the panel shows, even if the token sees more |
| `RETENTION_DAYS` | Event retention in D1 (default 90 days; events hold visitor IPs and user-agents, which are personal data) |
| `RISKY_APPROVAL` / `RISKY_LOGIN_MINUTES` | High-risk actions (allow an IP, "skip" rule, DNS target, weak SSL/TLS) need approval from another analyst (Approvals tab) and an Access login under N minutes old (default 15). With a single analyst in `ANALYSTS`, only the recent login applies |
| `ANALYSTS` | Who can make changes: emails, `@domain.com` or `group:<IdP group>`, comma-separated. Empty = everyone is an analyst only when `ALLOW_WRITE="false"`; with editing on, empty makes everyone a viewer (fails closed). Use explicit emails |
| `ZONE_ACL` | JSON with the zones per user or group, e.g. `{"group:soc":["*"],"ana@company.com":["example.com"]}`. Empty = everyone sees all. Invalid JSON closes everything |
| `BACKFILL_HOURS` | How far back to fetch on the first collection |
| `REPORT_UTC_OFFSET` | Time zone (hours from UTC) for the PDF reports and their schedule; default `-3` |
| `REPORT_RETENTION_DAYS` | Days reports are kept in R2 (default 365) |
| `CF_API_TOKEN` | **secret** (`wrangler secret put`) |

