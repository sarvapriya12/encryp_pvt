# Open questions and what only the maintainer can do

## Before any release
- Run `goreleaser check`, a snapshot build, and the CI workflow.
- Choose the GitHub owner and repository; replace `OWNER/REPO`.
- Generate the data signing keys (`tools/bundle keygen`); set the real data and feedback URLs.
- Deploy the feedback worker (`deploy/feedback-worker/SETUP.md`) and review `PRIVACY.md` (contact details are placeholders).
- Check the product name (domains, trademarks).
- Add a `NOTICE` file or a copyright holder if you want one.

## Largest gaps in the tool
1. Hand-written cryptography is not detected, so `implemented` findings never occur and proof evidence has nothing to attach to.
2. Bindings for C, C++, JS, TS, Rust and C# cover common APIs only, and their facts are `verify: true`.
3. Key sizes in names such as `aes-256-gcm` are not captured.
4. Only the NIST policy profile exists.
5. No held-out benchmark.

## Decisions still open
- Keep the `ENCRYP_DATA_EXTRA_KEYS` development override for data signing keys?
