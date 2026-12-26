# Setup for the maintainer: Cloudflare, step by step

Everything here is manual and has **not been done**. Nothing in this repository
creates accounts or deploys. Commands assume Windows PowerShell or Git Bash in
`deploy/feedback-worker/`. Re-read the linked Cloudflare pages before each step;
they change.

Docs: Workers limits https://developers.cloudflare.com/workers/platform/limits/,
D1 pricing https://developers.cloudflare.com/d1/platform/pricing/,
Workers Logs https://developers.cloudflare.com/workers/observability/logs/workers-logs/,
Wrangler configuration https://developers.cloudflare.com/workers/wrangler/configuration/,
Cron Triggers https://developers.cloudflare.com/workers/configuration/cron-triggers/,
D1 Time Travel https://developers.cloudflare.com/d1/reference/time-travel/.

Limits as read on 2026-12-09 (Free plan): Workers 100,000 requests a day, 10 ms CPU
per request, 50 subrequests; D1 5 million rows read and 100,000 rows written a day,
5 GB storage, 10 databases; one cron trigger set (5 per account); D1 Time Travel 7 days.

## 1. Account and sign-in

1. Create a Cloudflare account with an address dedicated to this project.
2. Turn on two-factor authentication immediately (Profile > Authentication). Prefer a
   hardware security key; keep recovery codes offline. Only this account can read reviews.
3. Do not create long-lived API tokens unless needed; `wrangler login` (OAuth) is enough.

## 2. Install tools

1. Install Node.js LTS.
2. `cd deploy/feedback-worker` then `npm install` (installs `wrangler` and `typescript`).
3. `node --test "test/*.test.ts"` and `npm run typecheck`; both should pass before deploying.
4. `npx wrangler login`.

## 3. Database

1. `npx wrangler d1 create encryp-feedback`
2. Copy the printed `database_id` into `wrangler.toml` (`[[d1_databases]]`).
3. `npx wrangler d1 execute encryp-feedback --remote --file=schema.sql`
4. Confirm: `npx wrangler d1 execute encryp-feedback --remote --command "select name from sqlite_master"`
   lists `reviews`, `counts`, `rate`, `daily`.

## 4. Secret

Generate a random value and store it as a secret (never in `wrangler.toml`):

```
openssl rand -hex 32
npx wrangler secret put RATE_SECRET
```

Changing it later only resets the hourly rate hashes.

## 5. Address

Pick one:

- **Custom domain on Cloudflare (preferred):** add a domain to the account, then uncomment
  `routes = [{ pattern = "feedback.<your domain>", custom_domain = true }]` in `wrangler.toml`.
- **workers.dev subdomain:** set `workers_dev = true` and remove the `routes` line. The
  address will be `https://encryp-feedback.<account>.workers.dev`; that exposes the account name.

## 6. Check the logging settings (privacy-critical)

1. `wrangler.toml` must keep `[observability] enabled = false`. Cloudflare's docs say new
   Workers have observability on by default and that logs can retain `cf-connecting-ip`.
2. After the first deploy, open the Worker in the dashboard: Observability / Logs must show
   disabled. Do not enable Logpush, Tail Workers or Analytics Engine for this Worker.
   Do not leave `wrangler tail` running.
3. Record in `PRIVACY.md` what you actually saw. Items we could not verify, which you can
   try to settle with Cloudflare documentation or support: whether Cloudflare keeps
   request-level IP records for Workers traffic and for how long; whether any
   platform analytics can be disabled for this Worker; where D1 data is stored.

## 7. Deploy

1. `npx wrangler deploy`
2. Note the URL. The cron `17 3 * * *` (UTC) is registered by the same deploy.

## 8. Smoke test (the manual test plan in README.md)

Point the CLI at the real URL without rebuilding:

```
$env:ENCRYP_FEEDBACK_URL = "https://<your address>"     # PowerShell
encrypp-inv feedback
```

Send one review, note the receipt, check it in D1 (`select * from reviews`), delete it with
`encrypp-inv feedback --delete <receipt>`, confirm exit code 1 on a second delete.
Check `select * from rate` shows only 32-hex buckets, no address.

## 9. Put the real addresses into the project

1. `internal/feedback/config.json`: set `endpoint` and `discussions_url`, rebuild.
2. `PRIVACY.md`: replace the `<feedback address>` and contact placeholders; update the
   "What we could not verify" section with what you learned.
3. `SECURITY.md`: replace the repository and contact placeholders; enable "Private
   vulnerability reporting" and Discussions in the GitHub repository settings.

## 10. Operating

- Read reviews: `npx wrangler d1 execute encryp-feedback --remote --command "select created_day, rating, comment from reviews order by created_day desc limit 50"`.
  Do not copy the comments to other systems; they may contain secrets or personal data.
- Check the D1 and Workers usage graphs now and then; the daily cap is 300 reviews (`DAILY_CAP`).
- If a user asks for deletion without a receipt, search by the exact comment text they give,
  then `delete from reviews where receipt_hash = '...'`. Deleted rows stay recoverable in
  D1 Time Travel for 7 days on the free plan; tell them.
- Retention runs by cron. Verify once after a day that it ran (dashboard > Triggers).
- Rotate access by removing old API tokens and keeping 2FA current.
