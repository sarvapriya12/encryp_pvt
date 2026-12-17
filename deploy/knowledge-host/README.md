# encryp-inv knowledge host (template)

Static hosting layout and Cloudflare template for serving signed knowledge data bundles (`manifest.json` and `knowledge-<version>.json`). **Not deployed.** What users are told about update requests: `../../PRIVACY.md`.

## Channels and static layout

Two separate static paths (or base URLs) mirror the two distribution tiers:

```
public/
  core/
    manifest.json               signed manifest for the public subset
    knowledge-<version>.json    bundle built from `bundle export-public`
  full/
    manifest.json               signed manifest for the full knowledge tree
    knowledge-<version>.json    bundle built from `data/knowledge`
  manifest.json                 placeholder root template (or alias to core/)
  knowledge-2026.12.0.json      placeholder bundle template
```

> **OPEN DECISION (access control for `full`):** Who may download the `full` channel (open to all users, or behind a token/entitlement check) is undecided and owned by the maintainer. Do not implement access control here until that decision is made; the `core` channel is public.

Clients trust the Ed25519 signature inside `manifest.json` and the SHA-256 hash of `knowledge-<version>.json`, not the host.

## Hosting options (Cloudflare)

1. **Cloudflare Workers Static Assets** (`[assets]` in `wrangler.toml`): serves `public/` directly as static files.
2. **Cloudflare R2** (`[[r2_buckets]]`, commented in `wrangler.toml`): store `knowledge-<version>.json` and `manifest.json` in an R2 bucket behind a custom domain or read-only static route.

## Privacy rules (`PRIVACY.md`)

- The client sends a plain `GET` per file (`User-Agent: encryp-inv`, `Accept: application/json`), with **no** tool version, platform, identifier, cookie, query string, or `Referer`.
- Observability / Workers Logs are switched off in `wrangler.toml` (`[observability] enabled = false`), matching `deploy/feedback-worker/wrangler.toml`.
- Cloudflare's own network/CDN request logging and free-tier static asset / R2 limits are **not verified** here (see `../../PRIVACY.md` and `../../docs/DISTRIBUTION.md`).

## Release upload order and caching

1. Upload `knowledge-<version>.json` **first** (content-addressed by version; safe to cache long-term, e.g., `Cache-Control: public, max-age=31536000, immutable`).
2. Upload `manifest.json` **last** (short cache or revalidated, e.g., `Cache-Control: public, max-age=300` or `no-cache`), so clients never see a manifest pointing to an unuploaded bundle.

See `../../docs/DISTRIBUTION.md` ("Publishing a release") for the offline build, signing, verification, and rollback steps.
