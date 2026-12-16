# Held-out product benchmark

## Release gate

The 80% goal is **unmet**. The four products have been pinned and scanned read-only, but their selected files have not had two independent operation-labeling passes. The existing fixture score was visible during development and is not evidence of performance on these products.

Release requires useful-operation precision and recall of at least 80% in the pooled labeled sample, at least 70% on each measure for each product, and at least 80% agreement on three severity bands. Full-inventory recall, triage accuracy, quantum-algorithm accuracy and file-coverage gaps are reported separately. A scan is never called complete when the report has unresolved algorithms or file gaps.

## Pinned products and diagnostic scans

Repositories and scan artifacts live in `D:\Encryp\Encryp\_workspace\holdout-products`, outside the scanner project. The repositories were checked out to these commits and were not built, imported or executed. The scans below used the updated readers before the later `js-sha256` and `uuid` v4 bindings; they are coverage diagnostics, not final scored results. The selection manifests remain unlabeled and record the current knowledge lock SHA-256 `84e72b5d68cc13bf2e12a948e77df2af7da596dc8a3d66bf909f16a8b25c0b2a` before labeling.

| Product | Commit | Review | Background | Leads | Coverage gaps | Unsupported or unclassified | Files seen | Unknown findings |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| Vault (Go) | `1dbd3f21bceca24be1b451bdc071e2d8711686a3` | 335 | 546 | 162 | 3,901 | 3,849 | 9,670 | 3 |
| Keycloak (Java) | `07fdad35f7ec0fbed18a3cb73401f38695de20f5` | 210 | 512 | 303 | 2,272 | 1,493 | 13,745 | 254 |
| Mattermost (Go/TypeScript) | `f804a8c60eb2582c5ac846088a91de9e00b23f50` | 36 | 161 | 27 | 6,924 | 2,289 | 16,585 | 1 |
| Sentry (Python/TypeScript) | `8d24a66271b61be2cdf0868fcad911ed32aa4786` | 113 | 2,798 | 8 | 2,689 | 2,306 | 24,043 | 45 |

Counts are distinct files for coverage and emitted records for findings and leads. They do not measure correctness. Coverage gaps include binary, oversized, unsupported and unclassified files; the unsupported column counts `no-reader` and `unclassified` only. Product scan JSON contains `coverage_gaps` and one `coverage_files` record per seen file.

The final stripped Windows CLI is 21,209,600 bytes. Keycloak and Mattermost scans were observed near 1.4 GB working memory before the wrapper-summary retention optimization; its memory impact has not been independently benchmarked. Large-repository memory use remains a release concern for a lightweight CLI.

## Audited development repository

A read-only rescan of the earlier audited repository using `--no-suppress --as-of 2026-12-12` is saved as `D:\Encryp\Encryp\_workspace\scan-post-final.json`. Against the audit's verified lower-bound inventory of 614 distinct operation/control `file:line` anchors, the scanner now anchors 359 (58.5%), up from 296 (48.2%). The 63 recovered anchors are three hashes and 60 random-number/UUID uses, mostly incidental Background inventory. The prior Unix-socket HTTP false alarm at `backend/open_webui/utils/machines/managed.py:236` is absent, and six dependency declarations are leads rather than operation findings. This comparison does not validate algorithm details, severity or held-out useful precision and recall. The final report has 4,836 visible file-coverage gaps, including partially parsed Svelte, Vue and HTML files.

The same rescan resolves `hmac.new(..., hashlib.sha256)` at `backend/open_webui/utils/auth.py:64` as HMAC with a SHA-256 digest, correcting one algorithm-detail error from the audit.

## Sampling and labeling protocol

`tools/heldout_select.py` selects 35 source and 15 configuration candidates by a fixed crypto/authentication/transport vocabulary in tracked **path names**, then 25 files from the remaining tracked files using seed `20261211`. It records the product commit and SHA-256 of the scanner knowledge lock before labeling. The four selection manifests currently say `unlabeled` and each has 50 candidates plus 25 random files. If fewer than 30 useful operations are found in a product, increase `--extra-blocks` by one and label the next fixed block of 25 ranked candidate files; the original random sample stays fixed. File selection does not read scanner findings.

Each reviewer labels every crypto-related operation and every scanner finding in the selected files independently, including benign uses, operation kind, resolution status, algorithm sets, unresolved algorithms, triage and severity. Adjudicate every disagreement. `tools/heldout_freeze.py` requires the two passes and adjudicated anchors to agree on coverage and writes a canonical JSONL file plus a digest in the selection manifest. The independent-review requirement is procedural; the tool cannot establish that reviewers did not consult one another. Freeze labels **before** the final whole-repository scan and do not tune rules to those labels. After a failed gate, use a fresh untouched holdout for later claims.

`tools/heldout_score.py` accepts one `--product SELECTION LABELS SCAN` triple per product. It rejects unfrozen labels, a changed label digest, labels outside the sample and samples with fewer than 30 useful operations. It groups findings by `file:line`, demands an exact set of known and allowed algorithms for a true positive, and reports useful precision/recall, per-product results, triage accuracy, three-band severity agreement, quantum-algorithm accuracy, full-inventory recall and coverage gaps. When one operation has several findings, its status is `unknown` if any part is unknown, otherwise `ambiguous` if any part is ambiguous. `allowed_algorithms` are possibilities, not a selected runtime algorithm. An unknown algorithm is an empty known-algorithm set with a reason in the finding. The score describes only the selected files, even though scans run on whole repositories.

## Current limitations

The present scanner follows simple wrapper parameters through at most eight call hops, but cannot resolve every wrapper, TLS client call, protocol negotiation or random-value destination. It does not model all version-dependent library defaults or every receiver type. The type inference added for Python constructor assignments is local and conservative; conflicting assignments produce an unknown result. Unsupported files remain visible gaps. No product precision, recall or severity agreement percentage is claimed until independent labels are frozen and scored.

## Verification status

`go test ./...`, `python tools/test_heldout_score.py` and `go run . knowledge check` passed. All four pinned checkouts remained clean after the read-only scans. The product reports and selection manifests are retained outside the scanner project; the original `report.json` was not overwritten. The release gate remains **unmet** because the two independent labeling passes and frozen adjudicated labels are still outstanding.
