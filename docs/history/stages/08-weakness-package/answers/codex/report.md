# Stage 08 report (2026-12-09)

The snapshot contained the weakness implementation in `internal/core/{resolve,config,suppress}` and its scan and command hooks. I completed the interrupted integration by repairing the test corpus copied without its small scoring labels, correcting config tests to assert the actual source line, and restoring a green gate. The resolver reports one-hop wrapper calls, constants with provenance, and config lookups; suppressions remain visible in JSON and do not trigger `--fail-on`.

Corpus acceptance cases checked in the scanner output: `py-wrapper-md5` resolved MD5 at line 11 through the wrapper; `py-sha1-constant` resolved SHA-1 at line 25 with its definition as provenance; `java-aes-concat` resolved AES-CBC at line 29; `py-env-algo` remained unknown at line 16 and showed `algo = os.environ["HASH_ALGO"]`. The targeted tests cover malformed `.encryp.yml` as exit 2, multi-hop abstention, and suppression behavior.

Strict whole-corpus scoring (208 labels, 178 positives): before stage 08, TP 59 / FP 4 / FN 119; after, TP 60 / FP 3 / FN 118 (precision 0.952381, recall 0.337079, F1 0.497925). Go 17/1/1, Java 18/1/0, Python 25/1/4. The other nine directories still have no registered scanner readers and are stage 09 work.

Files involved: `internal/core/{resolve,config,suppress}/`, `internal/core/scan/`, `internal/commands/scan.go`, `internal/core/readers/golang/walk.go`, `tests/core/{resolve_*,suppress_*,config_test.go,score_helpers_test.go,signals_data_test.go}`, `tests/datasync/notice_test.go`, and the restored `tests/core/testdata/score/corpus/{alpha,beta}/ground_truth.jsonl`.
