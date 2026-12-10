# Stage 02 verification

Real command output, captured on 2026-12-09 on Windows 11 (Git Bash), Go go1.26.7 windows/amd64. Nothing here is edited; where a command failed the failure is shown. Commands are run from `D:\Encryp\Encryp` unless a `cd` is shown.

## 1. The gate

### gofmt -l .
```
$ gofmt -l .
tests\core\walk_oracle_test.go
(exit code 0)
```
The one file listed, `tests/core/walk_oracle_test.go`, belongs to stage 03 (repo walker), which is being built in the same tree. It is not an observe or stage-02 file and was not touched. Every stage-02 file is clean: `gofmt -l internal/core/observe tests/core/observe_*_test.go` prints nothing (section 2).

### go vet ./...
```
$ go vet ./...
(exit code 0)
```

### go test ./... -count=1
```
$ go test ./... -count=1
?   	encrypinv	[no test files]
?   	encrypinv/data	[no test files]
?   	encrypinv/internal/commands	[no test files]
?   	encrypinv/internal/core/finding	[no test files]
?   	encrypinv/internal/core/knowledge	[no test files]
?   	encrypinv/internal/core/observe	[no test files]
?   	encrypinv/internal/core/score	[no test files]
?   	encrypinv/internal/core/walk	[no test files]
?   	encrypinv/internal/feedback	[no test files]
?   	encrypinv/internal/utils	[no test files]
ok  	encrypinv/tests/commands	3.544s
ok  	encrypinv/tests/core	6.596s
ok  	encrypinv/tests/feedback	3.557s
ok  	encrypinv/tests/rules	2.503s
ok  	encrypinv/tests/utils	2.089s
```

## 2. observe package

```
$ gofmt -l internal/core/observe tests/core/observe_*_test.go
(exit code 0, nothing listed = clean)

$ go list -f '{{join .Imports "\n"}}' ./internal/core/observe   # imports of the package
context
errors
fmt
path
sort
strings
unicode/utf8

$ go test ./tests/core -run Observe -count=1 -v   (result lines only)
--- PASS: TestObserveKindsAreValidAndDistinct (0.00s)
--- PASS: TestObserveCheckedAcceptsAGoodReader (0.00s)
--- PASS: TestObserveFileNewFillsIdentity (0.00s)
--- PASS: TestObserveSanitize (0.00s)
--- PASS: TestObserveToyReaderSurvivesHostileInput (0.00s)
--- PASS: TestObserveReadersHonourCancellation (0.00s)
--- PASS: TestObserveReadersDispatch (0.00s)
--- PASS: TestObserveCheckedPassesReaderErrorsThrough (0.00s)
--- PASS: TestObserveJSONRoundTrip (0.00s)
--- PASS: TestObserveSortIsCanonicalAndStable (0.00s)
--- PASS: TestObserveClipRaw (0.00s)
--- PASS: TestObserveCheckedRejectsBadOutput (0.00s)
--- PASS: TestObserveAlgorithmTripwireWorks (0.00s)
--- PASS: TestObserveImportsOnlyTheStandardLibrary (0.00s)
--- PASS: TestObserveValidate (0.00s)
--- PASS: TestObserveHoldsNoAlgorithmKnowledge (0.00s)
--- PASS: FuzzObserveClipRaw (0.00s)
--- PASS: FuzzObserveValidateNeverPanics (0.00s)
PASS
ok  	encrypinv/tests/core	5.107s

$ go test ./tests/core -run Observe -count=1 -coverpkg=encrypinv/internal/core/observe -cover
ok  	encrypinv/tests/core	3.669s	coverage: 96.8% of statements in encrypinv/internal/core/observe

$ go test ./tests/core -run ^$ -fuzz FuzzObserveClipRaw -fuzztime 5s
fuzz: elapsed: 7s, execs: 254789 (0/sec), new interesting: 11 (total: 101)
PASS
ok  	encrypinv/tests/core	7.954s
$ go test ./tests/core -run ^$ -fuzz FuzzObserveValidateNeverPanics -fuzztime 5s
fuzz: elapsed: 6s, execs: 372907 (0/sec), new interesting: 30 (total: 167)
PASS
ok  	encrypinv/tests/core	6.469s
```

## 3. Isolation: the main module is untouched, spikes build on their own

```
$ cat go.mod
module encrypinv

go 1.23.0

$ grep -rn "02-parser-spike" --include=*.go . | grep -v "^./stages"   # does anything in the main module import a spike?
(no matches = not imported)

$ go list -m all    # main module dependency list
encrypinv

$ ls stages/02-parser-spike/answers/spikes/*/go.mod stages/02-parser-spike/answers/spikes/b-cgo/smacker/go.mod
stages/02-parser-spike/answers/spikes/a-gotreesitter/go.mod
stages/02-parser-spike/answers/spikes/b-cgo/go.mod
stages/02-parser-spike/answers/spikes/b-cgo/smacker/go.mod
stages/02-parser-spike/answers/spikes/c-tokenizer/go.mod

$ cat stages/02-parser-spike/answers/spikes/a-gotreesitter/go.mod
module spikea

go 1.23.0

require github.com/odvcencio/gotreesitter v0.59.0

$ cd spikes/a-gotreesitter && gofmt -l . && CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go build -o spikeA.exe .   (spike A needs no C compiler)
ok: built with CGO_ENABLED=0

$ cd spikes/c-tokenizer && gofmt -l . && go vet ./... && go build .   (spike C is standard library only)
module spikec

go 1.23.0
ok

$ cd spikes/b-cgo && go vet ./...     (default C compiler: the 32-bit MinGW gcc)
# runtime/cgo
cc1.exe: sorry, unimplemented: 64-bit mode not compiled in

$ cd spikes/b-cgo && CC="zig cc -target x86_64-windows-gnu" go build .
ok: built with zig cc

$ python D:\Encryp\test_repos\tools\gen_ground_truth.py --check   (the corpus was only read, never edited)
c             18 cases  TP=16 TN=2 UNK=0
config        19 cases  TP=16 TN=3 UNK=0
cpp            9 cases  TP=7 TN=2 UNK=0
csharp        18 cases  TP=16 TN=2 UNK=0
go            20 cases  TP=18 TN=2 UNK=0
java          20 cases  TP=18 TN=2 UNK=0
javascript    18 cases  TP=16 TN=2 UNK=0
manifests     20 cases  TP=15 TN=5 UNK=0
pem            8 cases  TP=7 TN=1 UNK=0
python        34 cases  TP=29 TN=4 UNK=1
rust          15 cases  TP=13 TN=2 UNK=0
typescript     9 cases  TP=7 TN=2 UNK=0
total 208 cases
```

## 4. Spike results (recorded output; the files are in `stages/02-parser-spike/answers/spikes/results/`)

Reproduce with `bash spikes/realworld/fetch.sh WORKDIR/rw` then `bash spikes/run_all.sh WORKDIR`, `bash spikes/crossbuild.sh WORKDIR` and `tools/bench.ps1` (see `spikes/README.md`). Each spike also has its own README with the run command.

### Spike A: gotreesitter (pure Go): corpus scoring (`results/A.corpus.score.txt`)
```
lang          tier1   tier2    func   strlit   strarg   TNcmt   TNcode
java          17/18   18/18   18/18      7/7      6/7     1/1      1/1
c             14/16   16/16   16/16      1/1      1/1     1/1      1/1
cpp             3/7     7/7     7/7      2/2      2/2     1/1      1/1
javascript    16/16   16/16   15/15      7/7      5/7     1/1      1/1
typescript      6/7     7/7     7/7      4/4      2/4     1/1      1/1
rust          10/13   13/13   13/13        -        -     1/1      1/1
csharp        14/16   16/16   16/16        -        -     1/1      1/1
TOTAL         80/93   93/93   92/92    21/21    16/21     7/7      7/7
(TNcmt = comment-line TN cases with zero observations; TNcode = code-line TN cases that were nominated, informational)
  java java-aes-concat STRARG AES/
  java java-noise-comment TN obs=0 comment_line=True
  java java-noise-field TN obs=1 comment_line=False
  c c-noise-comment TN obs=0 comment_line=True
  c c-noise-var TN obs=1 comment_line=False
  cpp cpp-noise-comment TN obs=0 comment_line=True
  cpp cpp-noise-var TN obs=1 comment_line=False
  javascript js-ec-p256 STRARG prime256v1
  javascript js-webcrypto-aes-gcm STRARG AES-GCM
  javascript js-noise-comment TN obs=0 comment_line=True
  javascript js-noise-var TN obs=1 comment_line=False
  typescript ts-jwt-none STRARG none
  typescript ts-jwt-rs256 STRARG RS256
  typescript ts-noise-comment TN obs=0 comment_line=True
  typescript ts-noise-var TN obs=1 comment_line=False
  rust rs-noise-comment TN obs=0 comment_line=True
  rust rs-noise-const TN obs=1 comment_line=False
  csharp cs-noise-comment TN obs=0 comment_line=True
  csharp cs-noise-field TN obs=1 comment_line=False
```

### Spike A: gotreesitter (pure Go): trap fixtures (`results/A.traps.txt`)
```
java        real 5/5  wrongly-reported fake: -  missing real: -
c           real 4/4  wrongly-reported fake: ['fake_5']  missing real: -
cpp         real 4/4  wrongly-reported fake: -  missing real: -
javascript  real 5/5  wrongly-reported fake: -  missing real: -
typescript  real 5/5  wrongly-reported fake: -  missing real: -
rust        real 3/4  wrongly-reported fake: -  missing real: ['real_3']
csharp      real 5/5  wrongly-reported fake: -  missing real: -
TOTAL real found 31/32, fake reported 1
```

### Spike B: official go-tree-sitter (cgo via zig cc): corpus scoring (`results/B.corpus.score.txt`)
```
lang          tier1   tier2    func   strlit   strarg   TNcmt   TNcode
java          17/18   18/18   18/18      7/7      6/7     1/1      1/1
c             14/16   16/16   16/16      1/1      1/1     1/1      1/1
cpp             3/7     7/7     7/7      2/2      2/2     1/1      1/1
javascript    16/16   16/16   15/15      7/7      5/7     1/1      1/1
typescript      6/7     7/7     7/7      4/4      2/4     1/1      1/1
rust          10/13   13/13   13/13        -        -     1/1      1/1
csharp        14/16   16/16   16/16        -        -     1/1      1/1
TOTAL         80/93   93/93   92/92    21/21    16/21     7/7      7/7
(TNcmt = comment-line TN cases with zero observations; TNcode = code-line TN cases that were nominated, informational)
  java java-aes-concat STRARG AES/
  java java-noise-comment TN obs=0 comment_line=True
  java java-noise-field TN obs=1 comment_line=False
  c c-noise-comment TN obs=0 comment_line=True
  c c-noise-var TN obs=1 comment_line=False
  cpp cpp-noise-comment TN obs=0 comment_line=True
  cpp cpp-noise-var TN obs=1 comment_line=False
  javascript js-ec-p256 STRARG prime256v1
  javascript js-webcrypto-aes-gcm STRARG AES-GCM
  javascript js-noise-comment TN obs=0 comment_line=True
  javascript js-noise-var TN obs=1 comment_line=False
  typescript ts-jwt-none STRARG none
  typescript ts-jwt-rs256 STRARG RS256
  typescript ts-noise-comment TN obs=0 comment_line=True
  typescript ts-noise-var TN obs=1 comment_line=False
  rust rs-noise-comment TN obs=0 comment_line=True
  rust rs-noise-const TN obs=1 comment_line=False
  csharp cs-noise-comment TN obs=0 comment_line=True
  csharp cs-noise-field TN obs=1 comment_line=False
```

### Spike B: official go-tree-sitter (cgo via zig cc): trap fixtures (`results/B.traps.txt`)
```
java        real 5/5  wrongly-reported fake: -  missing real: -
c           real 4/4  wrongly-reported fake: ['fake_5']  missing real: -
cpp         real 4/4  wrongly-reported fake: -  missing real: -
javascript  real 5/5  wrongly-reported fake: -  missing real: -
typescript  real 5/5  wrongly-reported fake: -  missing real: -
rust        real 3/4  wrongly-reported fake: -  missing real: ['real_3']
csharp      real 5/5  wrongly-reported fake: -  missing real: -
TOTAL real found 31/32, fake reported 1
```

### Spike C: tokenizer: corpus scoring (`results/C.corpus.score.txt`)
```
lang          tier1   tier2    func   strlit   strarg   TNcmt   TNcode
java          17/18   18/18   18/18      7/7      6/7     1/1      1/1
c             14/16   16/16   15/16      1/1      1/1     1/1      1/1
cpp             3/7     7/7     7/7      2/2      2/2     1/1      1/1
javascript    16/16   16/16   15/15      7/7      5/7     1/1      1/1
typescript      6/7     7/7     7/7      4/4      2/4     1/1      1/1
rust          10/13   13/13   13/13        -        -     1/1      1/1
csharp        14/16   16/16   14/16        -        -     1/1      1/1
TOTAL         80/93   93/93   89/92    21/21    16/21     7/7      7/7
(TNcmt = comment-line TN cases with zero observations; TNcode = code-line TN cases that were nominated, informational)
  java java-aes-concat STRARG AES/
  java java-noise-comment TN obs=0 comment_line=True
  java java-noise-field TN obs=2 comment_line=False
  c c-noise-comment TN obs=0 comment_line=True
  c c-noise-var TN obs=3 comment_line=False
  c c-handwritten-chacha FUNC want='qround' got=['']
  cpp cpp-noise-comment TN obs=0 comment_line=True
  cpp cpp-noise-var TN obs=2 comment_line=False
  javascript js-ec-p256 STRARG prime256v1
  javascript js-webcrypto-aes-gcm STRARG AES-GCM
  javascript js-noise-comment TN obs=0 comment_line=True
  javascript js-noise-var TN obs=2 comment_line=False
  typescript ts-jwt-none STRARG none
  typescript ts-jwt-rs256 STRARG RS256
  typescript ts-noise-comment TN obs=0 comment_line=True
  typescript ts-noise-var TN obs=3 comment_line=False
  rust rs-noise-comment TN obs=0 comment_line=True
  rust rs-noise-const TN obs=2 comment_line=False
  csharp cs-pbkdf2 FUNC want='Kdf' got=['']
  csharp cs-secure-rng FUNC want='GoodRandom' got=['']
  csharp cs-noise-comment TN obs=0 comment_line=True
  csharp cs-noise-field TN obs=3 comment_line=False
```

### Spike C: tokenizer: trap fixtures (`results/C.traps.txt`)
```
java        real 5/5  wrongly-reported fake: -  missing real: -
c           real 4/4  wrongly-reported fake: ['fake_5']  missing real: -
cpp         real 4/4  wrongly-reported fake: -  missing real: -
javascript  real 5/5  wrongly-reported fake: -  missing real: -
typescript  real 5/5  wrongly-reported fake: -  missing real: -
rust        real 4/4  wrongly-reported fake: -  missing real: -
csharp      real 4/5  wrongly-reported fake: -  missing real: ['real_1']
TOTAL real found 31/32, fake reported 1
```

### Real-world agreement, A vs B vs C (`results/realworld.compare.txt`, summary lines)
```
=== java: A (tree, pure Go) vs B (tree, C runtime): per-file stats and observation overlap
A: bytes=7025023 parse_ms=272.3 files_with_errors=0 error_nodes=0 missing=0 calls=36223 literals=71374 failures=0
B: bytes=7025023 parse_ms=902.4 files_with_errors=0 error_nodes=0 missing=0 calls=36223 literals=71374 failures=0
files where error presence differs: 0  (A only: 0, B only: 0)
files where call count differs: 0
observations: A=107597 B=107597 identical=107597 onlyA=0 onlyB=0
--- java: reference A, candidate B
calls   : ref=36223 cand=36223 common=36223 recall=1.0000 precision=1.0000
literals: ref=71374 cand=71374 common=71374 recall=1.0000 precision=1.0000
--- java: reference A, candidate C (tokenizer)
calls   : ref=36223 cand=36267 common=35413 recall=0.9776 precision=0.9765
literals: ref=71374 cand=71374 common=71374 recall=1.0000 precision=1.0000
=== c: A (tree, pure Go) vs B (tree, C runtime): per-file stats and observation overlap
A: bytes=1947767 parse_ms=358.2 files_with_errors=181 error_nodes=586 missing=130 calls=7863 literals=115770 failures=0
B: bytes=1947767 parse_ms=13846.3 files_with_errors=181 error_nodes=586 missing=130 calls=7863 literals=115770 failures=0
files where error presence differs: 0  (A only: 0, B only: 0)
files where call count differs: 0
observations: A=123633 B=123633 identical=123633 onlyA=0 onlyB=0
--- c: reference A, candidate B
calls   : ref=7863 cand=7863 common=7863 recall=1.0000 precision=1.0000
literals: ref=115770 cand=115770 common=115770 recall=1.0000 precision=1.0000
--- c: reference A, candidate C (tokenizer)
calls   : ref=7863 cand=8015 common=7848 recall=0.9981 precision=0.9792
literals: ref=115770 cand=114756 common=112512 recall=0.9719 precision=0.9804
=== cpp: A (tree, pure Go) vs B (tree, C runtime): per-file stats and observation overlap
A: bytes=6176369 parse_ms=570.5 files_with_errors=389 error_nodes=5371 missing=2706 calls=58149 literals=162278 failures=0
B: bytes=6176369 parse_ms=1582.9 files_with_errors=389 error_nodes=5417 missing=2602 calls=57698 literals=162260 failures=0
files where error presence differs: 2  (A only: 0, B only: 2)
files where call count differs: 37
observations: A=220427 B=219958 identical=219845 onlyA=582 onlyB=113
--- cpp: reference A, candidate B
calls   : ref=58149 cand=57698 common=57633 recall=0.9911 precision=0.9989
literals: ref=162278 cand=162260 common=162244 recall=0.9998 precision=0.9999
--- cpp: reference A, candidate C (tokenizer)
calls   : ref=58149 cand=60345 common=55275 recall=0.9506 precision=0.9160
literals: ref=162278 cand=162490 common=158433 recall=0.9763 precision=0.9750
=== javascript: A (tree, pure Go) vs B (tree, C runtime): per-file stats and observation overlap
A: bytes=2176990 parse_ms=147.3 files_with_errors=1 error_nodes=1 missing=1 calls=13890 literals=27335 failures=0
B: bytes=2176990 parse_ms=272.8 files_with_errors=1 error_nodes=1 missing=1 calls=13890 literals=27335 failures=0
files where error presence differs: 0  (A only: 0, B only: 0)
files where call count differs: 0
observations: A=41225 B=41225 identical=41225 onlyA=0 onlyB=0
--- javascript: reference A, candidate B
calls   : ref=13890 cand=13890 common=13890 recall=1.0000 precision=1.0000
literals: ref=27335 cand=27335 common=27335 recall=1.0000 precision=1.0000
--- javascript: reference A, candidate C (tokenizer)
calls   : ref=13890 cand=13636 common=13636 recall=0.9817 precision=1.0000
literals: ref=27335 cand=27331 common=27331 recall=0.9999 precision=1.0000
=== typescript: A (tree, pure Go) vs B (tree, C runtime): per-file stats and observation overlap
A: bytes=891051 parse_ms=83.3 files_with_errors=0 error_nodes=0 missing=0 calls=6922 literals=8421 failures=0
B: bytes=891051 parse_ms=121.5 files_with_errors=0 error_nodes=0 missing=0 calls=6924 literals=8421 failures=0
files where error presence differs: 0  (A only: 0, B only: 0)
files where call count differs: 2
observations: A=15343 B=15345 identical=15343 onlyA=0 onlyB=2
--- typescript: reference A, candidate B
calls   : ref=6922 cand=6924 common=6922 recall=1.0000 precision=0.9997
literals: ref=8421 cand=8421 common=8421 recall=1.0000 precision=1.0000
--- typescript: reference A, candidate C (tokenizer)
calls   : ref=6922 cand=6295 common=6255 recall=0.9036 precision=0.9936
literals: ref=8421 cand=8336 common=8336 recall=0.9899 precision=1.0000
=== rust: A (tree, pure Go) vs B (tree, C runtime): per-file stats and observation overlap
A: bytes=3746139 parse_ms=229.3 files_with_errors=14 error_nodes=199 missing=6 calls=38023 literals=115362 failures=0
B: bytes=3746139 parse_ms=627.5 files_with_errors=14 error_nodes=199 missing=6 calls=38023 literals=115362 failures=0
files where error presence differs: 0  (A only: 0, B only: 0)
files where call count differs: 0
observations: A=153385 B=153385 identical=153385 onlyA=0 onlyB=0
--- rust: reference A, candidate B
calls   : ref=38023 cand=38023 common=38023 recall=1.0000 precision=1.0000
literals: ref=115362 cand=115362 common=115362 recall=1.0000 precision=1.0000
--- rust: reference A, candidate C (tokenizer)
calls   : ref=38023 cand=41319 common=37807 recall=0.9943 precision=0.9150
literals: ref=115362 cand=114014 common=113110 recall=0.9805 precision=0.9921
=== csharp: A (tree, pure Go) vs B (tree, C runtime): per-file stats and observation overlap
A: bytes=4053618 parse_ms=463.7 files_with_errors=30 error_nodes=70 missing=35 calls=24649 literals=55703 failures=0
B: bytes=4053618 parse_ms=1176.5 files_with_errors=30 error_nodes=70 missing=35 calls=24649 literals=55703 failures=0
files where error presence differs: 0  (A only: 0, B only: 0)
files where call count differs: 0
observations: A=80352 B=80352 identical=80352 onlyA=0 onlyB=0
--- csharp: reference A, candidate B
calls   : ref=24649 cand=24649 common=24649 recall=1.0000 precision=1.0000
literals: ref=55703 cand=55703 common=55703 recall=1.0000 precision=1.0000
--- csharp: reference A, candidate C (tokenizer)
calls   : ref=24649 cand=25007 common=24511 recall=0.9944 precision=0.9802
literals: ref=55703 cand=55703 common=55567 recall=0.9976 precision=0.9976
```

### Registry code path versus direct Parser.Parse (`results/registry_parity.txt`)
```
java: files=1311 bytes=7025023 parse=315.8ms extract=593.7ms heapAlloc=17MB sys=29MB
   java: identical to direct-import run
c: files=1213 bytes=1947767 parse=415.3ms extract=397.5ms heapAlloc=42MB sys=74MB
   c: identical to direct-import run
cpp: files=464 bytes=6176369 parse=593.1ms extract=712.7ms heapAlloc=49MB sys=102MB
   cpp: identical to direct-import run
javascript: files=164 bytes=2176990 parse=126.3ms extract=193.1ms heapAlloc=30MB sys=50MB
   javascript: identical to direct-import run
typescript: files=139 bytes=891051 parse=90.1ms extract=80.9ms heapAlloc=16MB sys=33MB
   typescript: identical to direct-import run
rust: files=559 bytes=3746139 parse=244.5ms extract=478.6ms heapAlloc=74MB sys=147MB
   rust: identical to direct-import run
csharp: files=656 bytes=4053618 parse=495.4ms extract=394.6ms heapAlloc=24MB sys=54MB
   csharp: identical to direct-import run
```

### Speed: whole-process wall time, min and median of 3, peak working set (`results/bench.txt`)
```

tool lang       wall_ms_min wall_ms_median peak_mb
---- ----       ----------- -------------- -------
A    java              1062           1284      81
A    c                  847            965      82
A    cpp               1532           1593     103
A    javascript         374            375      52
A    typescript         217            222      34
A    rust               846            969     127
A    csharp            1061           1077      56
B    java              1871           1910      17
B    c                21891          22002      34
B    cpp               3124           4375      44
B    javascript         657            950      20
B    typescript         358            376      15
B    rust              1639           1656      79
B    csharp            2063           2234      19
C    java               218            277      14
C    c                  154            188      28
C    cpp                188            234      35
C    javascript          97            106      15
C    typescript          63             73      12
C    rust               185            187      62
C    csharp             153            190      14



```

### Official binding versus C runtime without Go allocator callbacks (smacker; parse+extract in process, `results/smacker.timing.txt`)
```
java: files=1311 bytes=7025023 parse=458.2ms extract=976.1ms calls=36223 errnodes=0
c: files=1213 bytes=1947767 parse=12785.0ms extract=10885.1ms calls=7871 errnodes=603
cpp: files=464 bytes=6176369 parse=1566.2ms extract=1875.8ms calls=58019 errnodes=6010
javascript: files=164 bytes=2176990 parse=302.6ms extract=598.5ms calls=13890 errnodes=1
typescript: files=139 bytes=891051 parse=159.8ms extract=249.3ms calls=6924 errnodes=0
rust: files=559 bytes=3746139 parse=534.4ms extract=1165.7ms calls=38023 errnodes=200
csharp: files=656 bytes=4053618 parse=689.4ms extract=759.8ms calls=24641 errnodes=164
```

### Hostile inputs: 63 generated files per spike (`results/hostile.run.txt`)
```
=== A
java: files=9 bytes=6446946 parse=420.2ms extract=1355.6ms heapAlloc=463MB sys=496MB
c: files=9 bytes=5495805 parse=456.6ms extract=2070.1ms heapAlloc=355MB sys=504MB
cpp: files=9 bytes=5375787 parse=530.1ms extract=2102.0ms heapAlloc=419MB sys=532MB
javascript: files=9 bytes=6206906 parse=487.3ms extract=1151.0ms heapAlloc=459MB sys=480MB
typescript: files=9 bytes=6386934 parse=422.3ms extract=1193.1ms heapAlloc=458MB sys=488MB
rust: files=9 bytes=6026879 parse=460.9ms extract=1056.9ms heapAlloc=531MB sys=561MB
csharp: files=9 bytes=6446946 parse=729.7ms extract=1266.6ms heapAlloc=514MB sys=653MB
=== B
java: files=9 bytes=6446946 parse=1197.0ms extract=1395.5ms heapAlloc=90MB sys=209MB
c: files=9 bytes=5495805 parse=1530.3ms extract=1754.7ms heapAlloc=89MB sys=218MB
cpp: files=9 bytes=5375787 parse=1623.6ms extract=1755.6ms heapAlloc=141MB sys=205MB
javascript: files=9 bytes=6206906 parse=987.9ms extract=1278.9ms heapAlloc=88MB sys=214MB
typescript: files=9 bytes=6386934 parse=1160.3ms extract=1372.1ms heapAlloc=88MB sys=182MB
rust: files=9 bytes=6026879 parse=1274.0ms extract=1314.9ms heapAlloc=89MB sys=205MB
csharp: files=9 bytes=6446946 parse=1885.5ms extract=1614.5ms heapAlloc=98MB sys=213MB
=== C
java: files=9 bytes=6446946 extract=251.7ms
c: files=9 bytes=5495805 extract=358.9ms
cpp: files=9 bytes=5375787 extract=429.8ms
javascript: files=9 bytes=6206906 extract=305.8ms
typescript: files=9 bytes=6386934 extract=223.9ms
rust: files=9 bytes=6026879 extract=275.0ms
csharp: files=9 bytes=6446946 extract=565.4ms
--- checker: any per-file failure (panic/timeout/error) or any file over 2 s (parse+extract)
B csharp failures: [] slow(>2s): [('many_calls.cs', 2417)]
checked 3 spikes x 7 languages x 9 files = 189 runs; per-file failures: none unless listed above
```

### Cross-build, sizes, licences-of-linked-modules, cgo toolchain findings (`results/crossbuild.txt`)
```
### toolchain
go version go1.26.7 windows/amd64
gcc: mingw32 / gcc.exe (MinGW.org GCC-6.3.0-1) 6.3.0
0.17.1

### Spike A cross builds, CGO_ENABLED=0, -ldflags '-s -w'
(a) product shape: registry + 8 grammar_subset tags + gotreesitter_no_copyleft (./sizecheck parses files through the registry)
linux/amd64: exit=0  11018402 bytes (10.51 MB)  3s   ELF 64-bit LSB executable, x86-64, version 1 (SYSV), statically linke
darwin/arm64: exit=0  10517906 bytes (10.03 MB)  2s   Mach-O 64-bit arm64 executable, flags
windows/amd64: exit=0  11260416 bytes (10.74 MB)  1s   PE32+ executable (console) x86-64, for MS Windows, 8 sections
(b) the spike A binary itself (links all 206 grammars), gotreesitter_no_copyleft
linux/amd64: exit=0  31707298 bytes (30.24 MB)  0s
darwin/arm64: exit=0  31266738 bytes (29.82 MB)  0s
windows/amd64: exit=0  32023552 bytes (30.54 MB)  1s

### Spike A size matrix (windows/amd64, ./sizecheck = registry import + real parses)
all 206 grammars, default tags: 36383744 bytes (34.70 MB)
all 206 grammars, no_copyleft, -s -w: 30597632 bytes (29.18 MB)
grammar_set_core (Core100), no_copyleft, -s -w: 23361536 bytes (22.28 MB)
8 grammar_subset tags, no_copyleft, -s -w (recommended): 11260416 bytes (10.74 MB)
8 grammar_subset tags, no_copyleft, with symbols (no -s -w): 15570432 bytes (14.85 MB)
hello world, -s -w: 1672192 bytes (1.59 MB)
--- recommended build parsing real files through the registry:
grammars registered: 8
D:/Encryp/test_repos/java/src/main/java/fx/Ciphers.java java root: program bytes: 1593
D:/Encryp/test_repos/c/src/openssl_use.c c root: translation_unit bytes: 1201
D:/Encryp/test_repos/cpp/src/botan_cryptopp.cpp cpp root: translation_unit bytes: 719
D:/Encryp/test_repos/javascript/src/crypto_use.js javascript root: program bytes: 1328
D:/Encryp/test_repos/typescript/src/crypto_use.ts typescript root: program bytes: 976
D:/Encryp/test_repos/rust/src/main.rs rust root: source_file bytes: 1192
D:/Encryp/test_repos/csharp/src/CryptoUse.cs c_sharp root: compilation_unit bytes: 1440
D:/Encryp/test_repos/python/app/hashes.py no grammar

### Non-standard-library modules linked into spike A
github.com/odvcencio/gotreesitter@v0.59.0
spikea@

### Spike B (cgo). Default gcc first, then zig cc
-- CGO_ENABLED=0 (the C source is excluded, nothing to build):
github.com/tree-sitter/tree-sitter-c-sharp/bindings/go: build constraints exclude all Go files in C:\Users\<user>\go\pkg\mod\github.com\tree-sitter\tree-sitter-c-sharp@v0.24.0\bindings\go
github.com/tree-sitter/tree-sitter-c/bindings/go: build constraints exclude all Go files in C:\Users\<user>\go\pkg\mod\github.com\tree-sitter\tree-sitter-c@v0.24.2\bindings\go
github.com/tree-sitter/tree-sitter-java/bindings/go: build constraints exclude all Go files in C:\Users\<user>\go\pkg\mod\github.com\tree-sitter\tree-sitter-java@v0.23.5\bindings\go
-- default CC (MinGW mingw32):
# runtime/cgo
cc1.exe: sorry, unimplemented: 64-bit mode not compiled in
-- windows/amd64 via zig cc -target x86_64-windows-gnu: exit=0  18877440 bytes (18.00 MB)  0s
-- linux/amd64 via zig cc -target x86_64-linux-gnu: exit=0  20094296 bytes (19.16 MB)  1s
-- darwin/arm64 via zig cc -target aarch64-macos: exit=1    1s
error: unable to find dynamic system library "resolv" using strategy paths_first. searched paths: none
error: unable to find system framework "CoreFoundation". searched paths: none
-- cold-cache cost of the windows build (go clean -cache is NOT run; first build in this session took 37.8s)
```

### Cold build times (`results/coldbuild.txt`)
```
### cold-cache build times (fresh GOCACHE, module download cache warm), windows/amd64
A (product shape, pure Go): 85s
B (cgo via zig cc): 47s
C (stdlib only): 9s
hello-world Go cold: n/a
binary sizes -s -w: B 18877440 bytes, C 2285568 bytes
```
