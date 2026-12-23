# Privacy

Last updated: 2026-12-09. Status: written together with the code, **before any
server exists**. The feedback address and the contact details below are
placeholders until the maintainer fills them in. This is a plain-language
description, not legal advice.

## In short

- `encrypp-inv` has no telemetry, no usage statistics, no install counting, no
  account and no identifier. Scanning a repository never sends repository
  content or scan results over the network.
- In interactive terminal (TTY) sessions for commands such as `scan` (at most
  once a day), `encrypp-inv` checks for signed knowledge-data updates in the
  background unless disabled with `--offline`, `ENCRYP_OFFLINE=1`, or local
  data settings.
- If you paste a GitHub link into the app, it runs your own `git` program to
  read that one repository from github.com (GitHub sees your IP address and the
  repository you asked for, as for any `git clone`). Nothing is sent to us. An
  access token you paste is given to that one git process only and is never
  saved, logged or shown.
- The only data you can send is a **review that you choose to send** with
  `encrypp-inv feedback`, after it has shown you the exact request and you have
  confirmed (or passed `--yes`).
- A review is a rating (`good`, `okay` or `bad`) and an optional comment of up to
  1,000 characters. Nothing else.

## What is sent, and when

- When you run `encrypp-inv data update` (or when an interactive TTY session
  performs the once-daily background update check, unless `--offline` or
  `ENCRYP_OFFLINE=1` is set), the tool fetches the signed knowledge-data
  manifest/bundle with no user or repository data.
- When you run `encrypp-inv feedback`, the command shows you this before it
  sends anything:

```
POST https://<feedback address>/v1/feedback
Content-Type: application/json

{"rating":"okay","comment":"Works well, a bit slow on big repositories."}
```

That JSON is the entire body: the bytes you see are the bytes sent (a test
compares them). The comment is optional; without it the body is
`{"rating":"okay"}`.

The request also carries one extra header, `X-Encryp-PoW`, a number found by
trial and error from the body and the clock (a "proof of work" that makes bulk
abuse expensive). It holds no information about you.

## What is never sent

The tool version, your operating system, your language or locale, your user or
machine name, file names, paths, repository content, scan results, any contact
detail, any identifier or token, any timestamp from your side. The tool does not
read your repository when you run `feedback`. The HTTP client identifies itself
only as `encrypp-inv`, without a version.

Because nothing in the request identifies you, the service cannot link two
reviews to one person, and you cannot be asked for "your" data later except by
the receipt id described below.

## What the connection itself reveals

Any internet request reveals your IP address to the network it travels over and
to the server that receives it. For this service that server is Cloudflare's
network, which terminates the connection before our Worker code runs. Our code
reads the connecting address only to apply a rate limit (next section) and does
not store or log it. **What Cloudflare itself records about the request and for
how long is not something we could verify; see "What we could not verify".**
If that matters to you, do not use the command from an address you want to keep
out of Cloudflare's view (a VPN or Tor is your decision), or use the public
GitHub Discussions page instead, which has GitHub's own privacy terms.

## What the service stores

The Worker (source in `deploy/feedback-worker/`) keeps four small tables in a
Cloudflare D1 database:

| Table | Content | Kept |
| --- | --- | --- |
| `reviews` | hash of the receipt id, UTC date (day only), rating, comment | comment rows deleted after 12 months |
| `counts` | number of reviews per day and rating (no text) | kept |
| `rate` | per-hour counter under a keyed hash of the connecting address | deleted after about 2 hours |
| `daily` | number of reviews accepted per day (a safety cap) | deleted after about 2 days |

About the `rate` table: the hash is an HMAC under a secret and the current hour
number, cut to 128 bits. It cannot be turned back into an address without the
secret, it cannot be matched with an earlier hour, and the address is not
written anywhere. It exists only to stop one source from sending hundreds of
reviews. IPv6 addresses are reduced to their /64 prefix first.

The Worker has no logging calls and Workers Logs are switched off in its
configuration. It has no endpoint that returns reviews.

## Who can read it

Only the maintainer, through their own Cloudflare account (protected with
two-factor authentication) using the dashboard or `wrangler d1 execute`. The
code has no read endpoint and no admin interface. Cloudflare, as the hosting
provider, can technically access anything it hosts; see below.

## Free text can hold secrets

A comment is stored as you wrote it. Please do not paste secrets, passwords,
keys, personal data or code you do not want to share. The command warns you,
caps the length, and shows the exact text first. If you sent something you
should not have, delete it (next section).

## Retention and deletion

- Comments are deleted automatically after **12 months** (a daily job). The daily
  counts, which contain no text, are kept.
- Right after you send a review the command prints a **receipt id** (32 hex
  characters). It is shown once and not saved anywhere. Keep it if you may want
  to delete the review.
- To delete: `encrypp-inv feedback --delete <receipt id>` (it shows the request
  and asks first), or with any HTTP client:
  `curl -X DELETE https://<feedback address>/v1/feedback/<receipt id>`.
  The database stores only a hash of the receipt id, so nobody can delete a
  review without having it.
- Deleting removes the row (rating, comment, date). The anonymous per-day count
  stays; it contains no text.
- If you lost the receipt id, the maintainer cannot tell which review is yours
  (that is by design). If you tell them the exact comment text they can look it
  up and delete it: contact `<maintainer contact placeholder>`.
- Cloudflare documents that D1 keeps point-in-time history (Time Travel) for 7
  days on the free plan and that it is always on. A deleted row may therefore
  remain recoverable by the account owner for up to 7 days after deletion. We
  have no control over that setting.

## Desktop notifications

When a scan ends and the app's window is not in front, Encrypp can show a desktop notification with the name of what was scanned and the number of findings. It is made by a local program (PowerShell, `osascript` or `notify-send`) and nothing is sent anywhere; your system may keep it in its notification history. Switch it off in Settings ("Notify when a scan finishes").

## The app update check

The interactive app asks the download host, each time it starts, whether a newer version exists: one plain GET of `release.json`, with a generic client name and no version, platform, identifier or cookie. It reveals your IP address to the host as any download does. If a newer version is announced and you accept, the app downloads the archive for your platform (the file name tells the host which platform). The release file is signed and the archive is checked against a signed SHA-256 before anything is replaced. Switch it off with `ENCRYP_NO_UPDATE_CHECK=1`. The scanner command (`encrypp-inv`) never checks. Nothing about a scan is sent.

## The data update check

Planned, not implemented yet (stage 11). The design rule is that the check for
newer knowledge data is a plain download of a public, signed file at most once a
day, with no tool version, no identifier and no cookie, and a generic client
name. It reveals your IP address to the host serving the file in the same way
any download does. It can be turned off (`ENCRYP_NO_UPDATE_CHECK`,
`NO_UPDATE_NOTIFIER`, `DO_NOT_TRACK` and a config flag), never runs in CI or
without a terminal, and the tool works fully offline. This section will be
updated when the code exists.

## What we could not verify

Written 2026-12-09. These are open, and the tool does not claim otherwise.

1. **Cloudflare's own request records.** We could not verify whether Cloudflare
   keeps request-level logs or analytics that include client IP addresses for
   Workers traffic, for how long, or whether they can be turned off for a path.
   Workers Logs (which can hold `cf-connecting-ip`) are disabled in our
   configuration, but that does not cover everything Cloudflare may record on
   its network. Do not assume the maintainer or Cloudflare cannot see request
   metadata.
2. **Where D1 data is stored** and whether any region can be chosen. The
   documentation we read does not say.
3. **Backups beyond the documented 7-day Time Travel window** on the free plan.
4. **That a deployed Worker matches this repository.** No Worker has been
   deployed by this project yet. Once one is, the maintainer must check that
   logs are off and the secret is set, and update this file.
5. **Platform behaviour of the rate limit.** We deliberately do not use
   Cloudflare's Rate Limiting binding (we could not confirm it is available on
   the free plan) and count in D1 instead.

## Who is responsible

`<maintainer name and contact: placeholder>`. Under data-protection law an IP
address can be personal data; we avoid storing it, but the processing described
above (including by Cloudflare as a processor) still happens for the duration of
the request. If you are in the EU or UK you may ask the maintainer about your
data at the contact above; because reviews carry no identifier, the receipt id
or the exact comment text is the only way to find a review.

## Changes

Changes to this file are visible in the repository history. A change that sends
more data, or sends it at another time, will be listed in the release notes.
