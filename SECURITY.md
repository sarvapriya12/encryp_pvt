# Security policy

## Reporting a vulnerability

Please report security problems **privately**, not in public issues or
Discussions.

Use GitHub private vulnerability reporting: open this repository's **Security**
tab and choose **Report a vulnerability**. If that button is missing, open an
issue that only asks the maintainer for a private contact, with no details of
the problem.

Include what you found, how to reproduce it, the version or commit, and the
impact you expect. Please do not include real secrets or other people's data.
You do not need to say who you are.

The maintainer will acknowledge a report and keep you informed about the fix and
about credit if you want it. No response time is promised yet; this file will
state one once there is a team to keep it.

## What is in scope

- `encrypp-inv`: the CLI and its embedded data. It reads source files and never
  executes them; a way to make it execute scanned code, write outside its
  output, or read files the user did not point it at is a vulnerability.
- The signed data update mechanism (when implemented): signature, rollback,
  expiry and parsing problems.
- The feedback Worker in `deploy/feedback-worker/` and the `feedback` command:
  anything that stores or exposes an IP address, leaks reviews, lets someone
  read or delete other people's reviews, or bypasses the abuse limits so that
  they exhaust the quota.

## What is not in scope

- Wrong or incomplete cryptography findings (use a normal issue).
- Denial of service by sending many reviews: the Worker has rate limits and a
  daily cap on purpose, and reaching the cap only pauses new reviews.
- Problems in Cloudflare or GitHub themselves (report them to those providers).
- Anything that requires the attacker to already control the maintainer's
  account or machine.

## Supported versions

There is no release yet. Until there is, fixes land on the main branch.

## Handling the signing key

The data-signing private key is kept offline by the maintainer. A report that
suggests it is exposed is an emergency; use the private channel above and say so
in the first line.
