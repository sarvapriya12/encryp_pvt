# Python reader: decisions

Stage 05, step 2. Everything here was measured on this machine (Windows 11, Go 1.26.7, 12 logical CPUs, shared with other agents' builds, so timings are indicative and the ratios are the finding).

## 1. Parser: in-tree tokenizer and recursive-descent parser, not gotreesitter

**Choice (b).** `internal/core/readers/python` is a standard-library-only lexer plus parser (about 3,300 lines with comments). It tokenizes Python (layout tokens, string prefixes, triple quotes, f-string replacement fields), parses statements and expressions into a small tree, recovers per statement, and walks the tree into observations. The tokenizer idea follows stage 02 spike C (`spikes/c-tokenizer/lex.go`); the code is new because Python needs INDENT/DEDENT/NEWLINE and string forms spike C does not have. Provenance note is in `lex.go`.

**Rejected (a): gotreesitter's Python grammar.** Measured, and it works well; it was rejected for one reason that the numbers do not change: it cannot be linked into the untagged default build without GPL-derived code.

### What was measured

Reference sets (never executed, read as bytes only):

| Set | Files | Bytes |
|---|---|---|
| CPython 3.13 `Lib` (includes the whole `test` package, with deliberately odd syntax and the f-string torture tests) | 2,175 | 39.8 MB |
| CPython 3.10 `lib2to3` (code and py2 grammar fixtures) | 101 | n/a |
| `site-packages` of the Python installs and venvs on this machine (torch, matplotlib, aiohttp, debugpy and others) | 11,425 | 188.5 MB |

Method: `spike-treesitter/main.go` (own module, never linked into encrypinv) parses each file with the gotreesitter Python grammar and writes one line per `call` node (start line and column, argument count, enclosing def). The reader's JSON output is compared with `spike-treesitter/cmp.py` by (file, line, column) multiset. The tree-sitter parse is the reference, as in stage 02; neither side is hand-labelled, so this shows agreement, not absolute correctness. The absolute numbers are the corpus (30 of 30 positives, 4 of 4 negatives) and the trap tests.

#### 1.1 Agreement with the tree-sitter Python grammar

| Set | tree-sitter calls | reader calls | same position | recall vs ts | precision vs ts | argument count differs | function differs |
|---|---|---|---|---|---|---|---|
| CPython 3.13 Lib | 392,954 | 392,968 | 392,939 | 99.996% | 99.993% | 8 of 386,637 | 7 |
| lib2to3 (101 files) | 6,077 | 6,075 | 6,075 | 99.967% | 100% | 0 | 0 |
| site-packages (11,425 files) | 1,036,800 | 1,036,812 | 1,036,669 | 99.987% | 99.986% | 18 of 1,004,451 | 0 |

The calls that differ (15 missed and 29 extra in Lib, 131 and 143 in site-packages) were inspected by file and by sample. They are tree-sitter quirks or f-string torture tests, not reader bugs:

- tree-sitter starts a call node at a leading `*` in `[*ts.static_order()]` (the reader starts at the callee);
- tree-sitter misses `type(x).attr = value` (assignment target is a call), which the reader reports (the same pattern accounts for most extra calls in the site-packages set);
- the f-string torture tests of `test_fstring.py` (comments and nested same-quote strings inside replacement fields); comments inside multi-line fields are handled, a few of the stranger cases are not.

Two rules had to be chosen where the grammar and the reader could differ, and they are recorded here because they surface in observations:

- the position of a call is the start of its callee, not of an enclosing parenthesis (`(f(x))` reports `f`);
- a default value or annotation in a def header reports the def as its function (syntactically it is inside the def), although it is evaluated in the enclosing scope. Name resolution for it still uses the enclosing scope. Decorators report the enclosing scope.

#### 1.2 Speed

Whole 3.13 Lib (39.8 MB, 2,175 files), three runs, whole process:

| | Time |
|---|---|
| gotreesitter parse only, summed per file | 6.8 s (6.77 s on a second run) |
| reader: read, lex, parse, walk, sort, 392,968 calls and 650k observations | 3.6 s to 5.1 s |

site-packages (188.5 MB, 11,425 files): gotreesitter parse 37.9 s summed, no failure, ERROR nodes in 2 files (3 nodes), slowest file 705 ms; reader 25 s (idle machine, including writing 2.7 million observations as JSON) to 46 s (while other agents were building), slowest file under 500 ms.

On an idle machine the reader was about 1.5x to 2x faster than the tree-sitter parse alone; on a loaded one they were comparable. Both are fast enough; speed did not decide anything.

#### 1.3 Robustness

- Reader: `FuzzPyreaderRead`, 30 s runs, about 1.0 million executions each time, no crash, no hang, no internal error, every observation passes `observe.Validate` and canonical order (see verification.md). Plus the hostile-input table (empty, BOM, NUL, binary, invalid UTF-8, unterminated strings and brackets, 5,000-deep parentheses, 4,000-deep lists, 30,000-term chains, a 50,000-element table, junk tokens).
- gotreesitter: no panic or failure on any of the reference files; ERROR nodes in 2 of the 2,175 Lib files (`test_compile.py`, `badsyntax_3131.py`). It reports Python 2 syntax without ERROR nodes on the lib2to3 files tried, which says the grammar is lenient, not that those files are Python 3.

#### 1.4 Binary size (windows/amd64, `-ldflags "-s -w"`, `CGO_ENABLED=0`)

| Build | Size |
|---|---|
| hello world | 1.67 MB |
| hello + reader (observe, walk, reader) | 2.11 MB (+0.44 MB) |
| gotreesitter Python grammar only, standalone package `grammars/python`, **no tags** | 12.76 MB (+11.1 MB) |
| same with `-tags 'gotreesitter_no_copyleft'` | 12.71 MB |
| same with `-tags 'gotreesitter_no_copyleft grammar_subset grammar_subset_python'` | 9.36 MB (+7.7 MB) |

Stage 02 measured 10.74 MB for the eight-grammar build, so the Python grammar would add little on top of an already-linked tree-sitter runtime; the cost above is the runtime itself. The reader costs 0.44 MB.

### The deciding fact: the untagged build links GPL-derived scanner code

Findings from the module source (`gotreesitter@v0.59.0`), verified by `go tool nm` on the linked binary:

1. `grammars/python` is MIT-licensed (`licenses/grammars.json`: tree-sitter-python, MIT, Copyright (c) 2016 Max Brunsfeld; gotreesitter itself is MIT). The licence of the Python grammar is fine.
2. The standalone grammar package `grammars/python` imports `grammars/runtime`, which compiles the hand-ported external scanners of every grammar, including caddy and disassembly (GPL-3.0 upstream) and nim (MPL-2.0). Without `gotreesitter_no_copyleft`, an untagged `go build` that imports `grammars/python` links them: `go tool nm` shows 82 caddy/disassembly/nim symbols in the Python-only binary. Importing the registry package `grammars` instead links all 206 grammar blobs (29 MB in stage 02) and the same scanners.
3. The grammar blob bytes of the copyleft grammars are not linked when only `grammars/python` is imported (no `grammarblobs.blob*` symbol), so the leak is the scanner source, not the grammar tables. Still copyleft-derived code in the default binary.
4. The only switch is a build tag, and a tag cannot be set by our code on a dependency. `go build` and `go test ./...` run untagged by project rule.
5. Using only the root `gotreesitter` package and shipping our own copy of `python.bin` and the Python scanner would avoid it, but means vendoring generated tables and a certified scanner port into this tree. That is a larger and more fragile commitment than a 3,300-line reader that already agrees with the grammar on 99.99% of calls.

How an untagged build could link only the grammars it uses: import the per-language standalone packages (`grammars/<lang>`), never the registry package `grammars`. That removes unused blobs (Python-only: 12.8 MB instead of 29 MB) but not the GPL-derived scanner code in `grammars/runtime`; only `-tags gotreesitter_no_copyleft` removes that. The Java reader (another agent) and the later readers depend on gotreesitter; the orchestrator must decide how the default untagged build handles this for them (options: a `.goflags`/CI wrapper that always passes the tags and a test that fails an untagged link of `grammars/runtime`; or vendoring). That decision is outside this reader and is flagged in report.md.

### Decision

(b), because:

- no copyleft-derived code in any build, with or without tags, and no new tag requirement for Python (the product tag set stays `gotreesitter_no_copyleft grammar_subset grammar_subset_{java,c,cpp,javascript,typescript,tsx,rust,c_sharp}`; **do not add `grammar_subset_python`**: nothing imports the Python grammar);
- agreement with the tree-sitter grammar of 99.996% recall and 99.993% precision on 392,954 calls, 100% on the corpus, and the residual differences are in tree-sitter;
- 0.44 MB instead of 7.7 to 11.1 MB, and no dependency, no cgo, no tags;
- Python is a layout-sensitive but small grammar; the hard parts (f-string fields, soft keywords, error recovery) are covered by tests and by the fuzz target.

Costs accepted: the parser is ours (about 3,300 lines to maintain, covered by 24 test functions and a fuzz target), new Python syntax (for example 3.14 template strings) needs reader work, and unusual error recovery is heuristic: a statement that does not parse is skipped to the end of its logical line after a token-level scan for calls, and a bracket left open is closed when a line starts at column 0 with `def `, `class ` or `import `.

If this choice is reversed later: the reader is behind `observe.Reader`; a tree-sitter reader can replace it file by file. The comparison tool in `spike-treesitter/` reproduces every number above.

## 2. Observation conventions (all syntax, no algorithm knowledge)

| Topic | Choice | Why |
|---|---|---|
| Call position | line and byte column of the callee start (`a.b(c)` at `a`) | matches tree-sitter's call node (see 1.1) and the corpus lines |
| Call symbol | callee with the head resolved through imports and simple module aliases; a call inside a chain is written `name()` (`hashlib.md5().hexdigest`), a subscript `[]`, a head that is not a name `?` | the observe contract says fully qualified when resolvable from the same file, otherwise as written |
| Not resolved | names shadowed by a parameter or local assignment, names bound by two different imports (`try: import json except ImportError: import simplejson as json`), names bound by an import and an assignment | never guess; the import observations still list both candidates |
| Imports | `import a.b.c` -> Symbol `a.b.c`; `import a.b as x` -> Symbol `a.b`, Value `x`; `from m import n as k` -> Symbol `m.n`, Value `k`; `from m import *` -> Symbol `m.*`; relative imports keep their dots (`.pkg.name`) | one observation per imported name, at its own position |
| Function | the bare innermost def name, also for methods and nested defs; lambdas and comprehensions report the def around them; a class body reports the def around the class | the corpus labels use bare names; the model has no class field (gap) |
| Arguments | literal (string, number, bool, null), identifier (a name or dotted name), expression (everything else, source text clipped by `ClipRaw`); keyword arguments keep `Name`; `*x` and `**x` are expressions with the star in `Value` | contract of `observe.Arg` |
| Bytes literals | reported as string literals (`b"abc"` -> `abc`; bytes escapes above 0x7f become the code point with that value) | the model has no bytes literal type (gap) |
| Constants | module-level and class-level UPPER_CASE names (letters A-Z, digits, underscore, at least one capital); Symbol `NAME` or `Class.NAME`; Value is the folded literal when the right-hand side folds | plan: "module-level UPPER names" |
| Constant resolution | an identifier argument equal to a constant of the same file gets `Resolved` and `Provenance` (`const NAME at path:line`, `(number)` etc. for non-strings, plus the constants it was built from); `self.X`, `cls.X` and `Class.X` find class constants; a name assigned more than once, shadowed, or conditionally rebound is not resolved | never guess |
| Folding | string concatenation with `+`, implicit concatenation (a single literal), f-strings whose replacement fields are literals or constants (no conversion, no format spec, no `=`), integer `+ - * // % ** << >> \| & ^` with overflow guards, unary minus; anything else keeps `Resolved` empty and the expression text | plan: "pure literal folding"; provenance `folded literals at path:line` or `folded at path:line from const ...` |
| Stand-alone literals | strings and numbers that are not a direct call argument or a constant's value, including strings inside list/dict arguments | observe contract; spike behaviour |
| Prose | a stand-alone string of three or more words of which at least two are plain lowercase words is not reported. It is a shape rule with no word list. A direct call argument is always reported as written | TN corpus case (`return "SHA-1 and DES are not used in this module"`); contract "never emit observations from prose" |
| Docstrings | any statement that is only a string expression (module, class, def, attribute docstrings, stray strings) is skipped, including its f-string holes | such a statement has no effect |
| Comments | never tokens | contract |
| Annotations, defaults, decorators | calls in them are observed (decorator and default values too); parameter and variable annotations are walked like expressions | a call is a call; tree-sitter does the same |
| f-string replacement fields | parsed as expressions and walked, so `f"{h(x)}"` reports `h` | the call executes |
| Python 2 and malformed lines | the statement is skipped to the end of the logical line after a scan that finds `name(...)` calls inside it (`print "x", f(1)` still yields `f`); a malformed `def` or `class` header still opens its scope | real repositories contain such files |
| Limits | maximum expression nesting 200, statement nesting 150, operator or trailer chain 20,000, one string literal value 64 KiB, fallback scan 200,000 steps per statement | the reader never recurses without bound or goes quadratic on hostile input |

## 3. Not done on purpose

- **Function-local constants** (`algo = "md5"` then `hashlib.new(algo)` in the same function) are not resolved: the plan names module-level UPPER constants, and the corpus case with a local variable (`py-env-algo`) must stay unknown. A later stage can do data flow with the observations.
- **Instance and wrapper tracking** (`h = hashlib.md5(); h.update(x)`, one-hop wrappers): out of scope for a reader. The facts a later stage needs are present: the wrapper's inner call has an identifier argument (`name`) and `Function = digest_with`, the outer call has the literal.
- **Star-import contents** are not resolved (names from `from m import *` stay as written); the `m.*` import observation notes it.
- **Conditional aliasing** (`if x: from a import f else: from b import f`) is ambiguous and stays as written.
- **`global`/`nonlocal`** are parsed and ignored: a function that assigns a global name locally shadows it.
- **Number literals as stand-alone observations** are reported (the contract allows them and hand-written code needs them), including `0` in `a[0]`; filtering is for the later stage.
