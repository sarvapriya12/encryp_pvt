# Stage 13 verification (2026-12-09, Windows 11, go1.26.7)

Scope note: other agents were editing `internal/core/scan` and the bindings tests while this stage ran. An earlier full run of `go test ./...` had 2 failures, both in `tests/core/scan_bindings_test.go` (`TestScanbindEveryBindingHasFixtures`: four bindings without a fixture group, `TestScanbindFixtureOutcomes/python/py-cryptography-keys`: one manifest difference). Those are the other stage's tests and were not touched; the final run below is fully green.

## gofmt -l .
```
(no output)
```
## go vet ./...
```
exit 0
```
## go test ./... -count=1
```
ok  	encrypinv/tests/commands	7.481s
ok  	encrypinv/tests/core	17.624s
ok  	encrypinv/tests/datasync	3.720s
ok  	encrypinv/tests/feedback	6.664s
ok  	encrypinv/tests/rules	4.532s
ok  	encrypinv/tests/utils	3.919s
```
## go test ./tests/core -count=1 -skip Scanbind
```
ok  	encrypinv/tests/core	18.509s
```
## verify tests only (-v, pass lines)
```
--- PASS: TestVerifyFlagIsDerived (0.00s)
--- PASS: TestVerifyExternalRunner (9.03s)
--- PASS: TestVerifyProveHint (0.00s)
--- PASS: TestVerifyFixturesHashToEvidence (0.01s)
--- PASS: TestVerifyGoMethodSymbols (0.01s)
--- PASS: TestVerifyGoBuildContextIsShown (0.00s)
--- PASS: TestVerifyStaleFixtureLoads (0.00s)
--- PASS: TestVerifyValidEvidenceUpgradesFinding (0.01s)
--- PASS: TestVerifyScopeNeverWidened (0.02s)
--- PASS: TestVerifyNeverTrustsAnExistingVerified (0.02s)
--- PASS: TestVerifyProveCommand (0.00s)
--- PASS: TestVerifyEvidenceCoversWholeGoPackage (0.01s)
--- PASS: TestVerifyModelPins (0.03s)
--- PASS: TestVerifyDigestPinCatchesWellFormedEdit (0.03s)
--- PASS: TestVerifyLoadRejectedDir (0.01s)
--- PASS: TestVerifyModifiedSourceDoesNotUpgrade (0.05s)
--- PASS: TestVerifyTamperedEvidenceRejected (0.03s)
--- PASS: TestVerifyScopeIsVerbatim (0.06s)
--- PASS: TestVerifyMatchRefusals (0.04s)
--- PASS: TestVerifyLoadDirEdges (0.07s)
--- PASS: TestVerifyUpgradeReadsOnlyWhatItNeeds (0.06s)
--- PASS: TestVerifyUpgradeKeepsExistingDetail (0.06s)
--- PASS: TestVerifyPartiallyValidDirectoryStillWorks (0.09s)
--- PASS: TestVerifyLoadValidDir (0.03s)
--- PASS: TestVerifyMissingEvidenceLeavesLevel (0.07s)
--- PASS: TestVerifyUnknownSchemaRejected (0.11s)
--- PASS: FuzzVerifyLoad (0.01s)
coverage: 92.2% of statements in encrypinv/internal/core/verify
ok  	encrypinv/tests/core	10.624s	coverage: 92.2% of statements in encrypinv/internal/core/verify
```
## go test ./tests/core -run ^$ -fuzz FuzzVerifyLoad -fuzztime 20s
```
fuzz: elapsed: 21s, execs: 724842 (68987/sec), new interesting: 42 (total: 231)
fuzz: elapsed: 21s, execs: 724842 (0/sec), new interesting: 42 (total: 231)
PASS
ok  	encrypinv/tests/core	21.717s
```
## independence grep
`grep -rn "ProjectEncryp\|\"encryp/" --include=*.go --include=go.mod D:\Encryp\Encryp`
```
(no output, grep exit 1)
```
go.mod has no replace directive:
```
(no output, grep exit 1)
```
