# Encrypp download host

One Cloudflare Pages project (static files only, no code) at `https://oss.encrypp.com` serves everything a user downloads:

```
install.sh, install.ps1                 the one-command installers
encrypp_<os>_<arch>.tar.gz | .zip        the app and the scanner, six platforms
SHA256SUMS, VERSION                     what the installers check
release.json                            signed description of the release the app updates itself from
data/manifest.json                      signed knowledge manifest (the app's update host is .../data)
data/knowledge-<version>.json           the signed knowledge bundle
```

`public/` is generated and not committed, except `index.html`, `_headers`, `sample-report.json`, `icon.svg`, `demo/` and `fonts/` (two OFL fonts with their licence texts). `_headers` sets the cache rules.

The page's demo video is `public/demo/encryp-demo.mp4`, `.webm` and `poster.jpg` (about 10 MB, committed so a deploy from the repository has everything the page needs). Regenerate them with `tools/demo-video` (see its comments in `render.mjs`).

## Publish

Releases and data go out with `tools/publish` (see `docs/PUBLISHING.md`): it builds, signs, verifies, deploys by direct upload, then downloads the live files like a client and compares them. The manual route, for an emergency, is `go run ./tools/release` or `go run ./tools/bundle build` into `public/` and then `npx wrangler pages deploy ./public --project-name <project> --branch main`; a Pages deployment replaces everything, so `public/` must hold the whole site (page, installers, archives, `release.json` and `data/`).

The signing keys are `primary.pem` and `backup.pem`, never in the repository. The data manifest and `release.json` expire after 90 days; `publish status` reports the days left.

## Privacy

Pages serves static files and keeps no request logs of its own here. The app sends a plain GET with no tool version, platform or identifier (`PRIVACY.md`). Cloudflare's own network logging is outside this repository's control.

## The old address

Apps built before 0.6.0 look for updates at the old workers.dev address. `wrangler.worker.toml` is that old Worker. Keep it up until those apps have updated to the first release that knows `oss.encrypp.com` (`docs/PUBLISHING.md`, "Moving from the old address").
