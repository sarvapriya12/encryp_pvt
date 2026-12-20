# Encrypp download host

One Cloudflare Worker (static assets only, no code) at `https://encryp.xenon-sarvapriya.workers.dev` serves everything a user downloads:

```
install.sh, install.ps1                 the one-command installers
encrypp_<os>_<arch>.tar.gz | .zip        the app and the scanner, six platforms
SHA256SUMS, VERSION                     what the installers check
data/manifest.json                      signed knowledge manifest (the app's update host is .../data)
data/knowledge-<version>.json           the signed knowledge bundle
```

`public/` is generated and not committed, except `index.html`, `_headers` and `fonts/` (two OFL fonts with their licence texts). `_headers` sets the cache rules.

The page's demo video is `public/demo/encryp-demo.mp4`, `.webm` and `poster.jpg`. Regenerate them with `tools/demo-video` (see its comments in `render.mjs`); they are not committed.

## Publish a release

From the repository root, with `wrangler login` done once:

```
go run ./tools/release -version <V> -base-url https://encryp.xenon-sarvapriya.workers.dev -out deploy/download-host/public
cd deploy/download-host && npx wrangler deploy
```

## Publish or re-sign the knowledge data

The signing keys are `primary.pem` and `backup.pem` in `%USERPROFILE%\.encryp-signing\` (never in the repository; keep an offline copy). The version must be higher than the last published one, and the manifest expires after 90 days, so re-sign about every 30 days.

```
go run ./tools/bundle build -data data/knowledge -out deploy/download-host/public/data -version <V> -key <primary.pem> -backup-key <backup.pem> -summary "<one line>"
go run ./tools/bundle verify -manifest deploy/download-host/public/data/manifest.json -bundle deploy/download-host/public/data/knowledge-<V>.json -pub <primary hex> -pub <backup hex> -data data/knowledge
cd deploy/download-host && npx wrangler deploy
```

## Privacy

Workers Logs are off (`wrangler.toml`). The app sends a plain GET with no tool version, platform or identifier (`PRIVACY.md`). Cloudflare's own network logging is outside this repository's control.

## Later: a custom domain

Set `workers_dev = false`, add `routes = [{ pattern = "get.<domain>", custom_domain = true }]`, change `base_url` in `internal/datasync/config.json`, and re-run the release with the new `-base-url`. Existing installs keep the old address in their binary, so keep the workers.dev site up until they have updated.
