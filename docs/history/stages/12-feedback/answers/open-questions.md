# Stage 12 open questions

## Needs the user or maintainer

1. **Real endpoint and GitHub Discussions URL.** Placeholders in `internal/feedback/config.json`, `PRIVACY.md`, `SECURITY.md`. Until set, `encryp-inv feedback` fails with the (placeholder) Discussions link and makes no request.
2. **Security contact and responsible-person details** in `SECURITY.md` and `PRIVACY.md` (placeholders; I invented no email address).
3. **Cloudflare account, D1 database, secret, deploy, custom domain vs workers.dev.** All manual: `deploy/feedback-worker/SETUP.md`.
4. **Is 1000 characters the final cap?** docs/PLAN.md suggested considering 280. Implemented 1000 (the plan's deliverable). Changing it means editing `MaxCommentRunes`, `MAX_COMMENT_CHARS` and `schema.sql`.
5. **Defaults** `DAILY_CAP=300`, `RATE_LIMIT_PER_HOUR=5`, `MIN_POW_BITS=20`: my choices, adjustable in `wrangler.toml`.
6. **A response-time promise in `SECURITY.md`** is deliberately absent.
7. **GDPR roles and a lawful-basis statement** are not written; PRIVACY.md is not legal advice. A lawyer's review may be wanted before launch.

## Unverified facts (marked `verify`)

1. Whether Cloudflare keeps request-level records including client IPs for Workers traffic, for how long, and whether they can be disabled. PRIVACY.md says so.
2. Where D1 data is stored; whether a region can be chosen. The D1 data-security page does not say.
3. Backups beyond D1 Time Travel (7 days Free; the page says it is always on and gives no way to disable it).
4. Whether the Workers Rate Limiting binding is available on the Free plan (not used).
5. That `wrangler.toml` as written is accepted and does what it says (`[observability] enabled = false`, `head_sampling_rate = 0`, `preview_urls = false`, `workers_dev = false`, cron table, D1 binding). Written from the docs; wrangler was not run. Compatibility date set to 2026-12-09.
6. That the free plan's 10 ms CPU limit is enough for the handler (a few SHA-256/HMAC operations; D1 waiting is not CPU time). Not measured.
7. That real D1 behaves like SQLite for the SQL used (upsert with `WHERE` in `DO UPDATE`, `RETURNING`, `WITHOUT ROWID`, `CHECK`, numbered `?N` parameters). All are SQLite features and D1 is documented as SQLite, but only `node:sqlite` was exercised.
8. TypeScript types: `tsc` could not run here. Package versions in `package.json` (`typescript ^5.9`, `wrangler ^4`) are from memory, not checked against the registry.
9. The Go client's behaviour through a corporate proxy or with TLS interception was not tested.

## Known limits of the design

- The same signed request can be replayed for 10 minutes (rate limit and cap apply).
- A determined attacker with many source addresses and CPU can still fill the daily cap, which pauses feedback only.
- The boundary test checks imports, not `os/exec` of a network tool.
- Anyone who sees the body can read the comment; the user is warned, shown the text and can delete it.
