# Python reader: verification

Machine: Windows 11, Go 1.26.7, `CGO_ENABLED` default for tests; other agents were building at the same time, so timings are indicative. Commands run from `D:\Encryp\Encryp`.

## Gate (at the end, whole tree)

```
gofmt -l .            -> (empty)
go vet ./...          -> (no output)
go test ./... -count=1
  ok  encrypinv/tests/commands   5.828s
  ok  encrypinv/tests/core       38.065s
  ok  encrypinv/tests/datasync   19.985s
  ok  encrypinv/tests/feedback   4.681s
  ok  encrypinv/tests/rules      2.275s
  ok  encrypinv/tests/utils      1.662s
```

## Python reader tests

```
go test ./tests/core -run Pyreader -count=1 -v
  25 PASS lines (24 test functions plus the corpus subtests helpers)
  python corpus positives: 30 of 30 covered (2 by the weaker def-line rule)
  python corpus negatives: 4 of 4 silent
```

## Fuzz

```
go test ./tests/core -run XXX -fuzz FuzzPyreaderRead -fuzztime 30s
  run 1 (before the parser bound fixes): 266,877 execs, 328 corpus entries, PASS
  run 2: 995,220 execs, 695 corpus entries, PASS
  run 3 (final tree, busy machine): 229,757 execs, PASS
```

The target asserts: no panic, no error from `Read`, every observation passes `observe.Validate`, canonical order and file/lang labels (via `observe.Checked`).

## Comparison with tree-sitter (decision numbers)

Commands and tool: `spike-treesitter/`. Raw results are summarised in `decisions.md` section 1; the large JSONL files were not kept (about 400 MB).

## Not run

`go test -race` (not possible on this machine, see CLAUDE.md); Linux and macOS.
