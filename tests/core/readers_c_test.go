package core_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/c"
)

type creaderRow struct {
	ID, Label, File, Match string
	Line                   int
}

func creaderEvidence(o observe.Observation, match string) bool {
	if match == "" {
		return false
	}
	if o.Kind != observe.KindCall && o.Kind != observe.KindConfigKey && o.Kind != observe.KindPEM && o.Kind != observe.KindDependency {
		return false
	}
	sym := o.Symbol
	if o.Kind != observe.KindPEM {
		for _, sep := range []string{"::", ".", "/", ":"} {
			if i := strings.LastIndex(sym, sep); i >= 0 {
				sym = sym[i+len(sep):]
			}
		}
	}
	parts := []string{sym}
	if o.Kind == observe.KindConfigKey {
		parts = append(parts, o.Value)
		if strings.ContainsAny(o.Value, "()=><.,") {
			for _, token := range regexp.MustCompile(`[A-Za-z0-9_]+`).FindAllString(o.Value, -1) {
				if len(token) >= 4 {
					parts = append(parts, token)
				}
			}
		}
	}
	for _, a := range o.Args {
		parts = append(parts, a.Value, a.Resolved)
	}
	for _, p := range parts {
		if p == "" {
			continue
		}
		boundary := regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(p) + `([^A-Za-z0-9_]|$)`)
		if boundary.MatchString(match) {
			return true
		}
	}
	return false
}

// creaderKnownGaps lists corpus labels that point at a reference, an import or a
// definition rather than a call, config key or PEM block. No reader emits an
// observation for them yet (an identifier-reference observation kind would be
// needed; see docs/history/stages/09-more-languages/answers/open-questions.md). A listed gap
// that starts to pass fails the test, so the list cannot go stale.
var creaderKnownGaps = map[string]string{
	"c-rsa-pkcs1":          "label is `return RSA_PKCS1_PADDING`: a constant reference, no call",
	"c-handwritten-chacha": "label is a function definition (`void qround(`): needs a definition observation (stage 08)",
	"rs-ring-gcm":          "label is a path argument `aead::AES_256_GCM` on its own line",
	"rs-rsa-pkcs1":         "label is a `let _old = Pkcs1v15Encrypt` unit-struct reference, no call",
	"rs-ml-kem":            "label is a type path `ml_kem::MlKem768`, no call",
	"ts-ml-kem":            "label is an import specifier list `ml_kem768 }`",
}

func creaderCorpus(t *testing.T, dir, lang string, rd observe.Reader) (int, int) {
	t.Helper()
	root := os.Getenv("ENCRYP_TEST_REPOS")
	if root == "" {
		root = filepath.Join("..", "..", "_workspace", "test_repos")
	}
	root = filepath.Join(root, dir)
	b, err := os.ReadFile(filepath.Join(root, "cases.json"))
	if err != nil {
		t.Skipf("corpus missing: %s", root)
	}
	var cases []creaderRow
	if err = json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	matches := map[string]string{}
	for _, r := range cases {
		matches[r.ID] = r.Match
	}
	fh, err := os.Open(filepath.Join(root, "ground_truth.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 4096), 1<<20)
	cache := map[string][]observe.Observation{}
	covered, tp, clean, tn := 0, 0, 0, 0
	for sc.Scan() {
		var row creaderRow
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		if _, ok := cache[row.File]; !ok {
			src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(row.File)))
			if err != nil {
				t.Fatal(err)
			}
			o, err := observe.Checked(rd).Read(context.Background(), observe.File{Path: row.File, Lang: lang, Content: src})
			if err != nil {
				t.Fatalf("%s: %v", row.File, err)
			}
			cache[row.File] = o
			lines := strings.Count(string(src), "\n") + 1
			seen := map[string]bool{}
			for _, x := range o {
				if x.Line < 1 || x.Line > lines {
					t.Errorf("%s: observation line %d outside 1..%d", row.File, x.Line, lines)
				}
				key := string(x.Kind) + ":" + strconv.Itoa(x.Line) + ":" + strconv.Itoa(x.Col) + ":" + x.Symbol
				if seen[key] {
					t.Errorf("%s: duplicate %s", row.File, key)
				}
				seen[key] = true
			}
		}
		obs := cache[row.File]
		if row.Label == "TP" || row.Label == "UNK" {
			tp++
			found := false
			for _, o := range obs {
				if o.Line == row.Line && (lang == "pem" && o.Kind == observe.KindPEM || lang != "pem" && creaderEvidence(o, matches[row.ID])) {
					found = true
					break
				}
			}
			reason, gap := creaderKnownGaps[row.ID]
			switch {
			case !found && gap:
				t.Logf("%s: known gap: %s", row.ID, reason)
			case !found:
				t.Errorf("%s: no strict evidence at %s:%d, match %q", row.ID, row.File, row.Line, matches[row.ID])
			case gap:
				t.Errorf("%s: listed as a known gap but now has evidence; remove it from creaderKnownGaps", row.ID)
			default:
				covered++
			}
		}
		if row.Label == "TN" {
			tn++
			bad := false
			// Source readers must be silent on TN lines (comments, prose, names that merely
			// contain an algorithm word). Config and manifest readers legitimately emit
			// every key, so only their explicit noise/invalid rows are checked.
			if (lang != "config" && lang != "manifests") || strings.Contains(row.ID, "noise") || strings.Contains(row.ID, "invalid") {
				for _, o := range obs {
					if o.Line == row.Line && (o.Kind == observe.KindCall || o.Kind == observe.KindConfigKey || o.Kind == observe.KindLiteral || o.Kind == observe.KindPEM) {
						t.Errorf("%s: noise observation: %+v", row.ID, o)
						bad = true
					}
				}
			}
			if !bad {
				clean++
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s strict corpus TP/UNK %d/%d TN %d/%d", dir, covered, tp, clean, tn)
	return tp, tn
}

func TestCreaderCorpus(t *testing.T) { creaderCorpus(t, "c", "c", c.Reader{}) }

func TestCreaderDisabledRegion(t *testing.T) {
	src := []byte("#if 0\nvoid f(){bad();}\n#endif\nvoid g(){good();}\n")
	obs, err := c.Reader{}.Read(context.Background(), observe.File{Path: "x.c", Lang: "c", Content: src})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if o.Line == 2 {
			t.Fatalf("disabled code observed: %+v", o)
		}
	}
}

func TestCreaderNoAlgorithmKnowledge(t *testing.T) {
	for _, name := range []string{"c", "cpp", "js", "ts", "rust", "csharp", "config", "manifest"} {
		files, err := filepath.Glob(filepath.Join("..", "..", "internal", "core", "readers", name, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			src, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range observeScanForAlgorithmWords(file, src) {
				t.Errorf("reader contains algorithm knowledge: %s", word)
			}
		}
	}
}

func TestCreaderMacroConstant(t *testing.T) {
	o, e := observe.Checked(c.Reader{}).Read(context.Background(), observe.File{Path: "x.c", Lang: "c", Content: []byte("#define SIZE 42\nvoid f(){ use(SIZE); }")})
	if e != nil {
		t.Fatal(e)
	}
	constant, folded := false, false
	for _, x := range o {
		if x.Kind == observe.KindConstant && x.Symbol == "SIZE" && x.Value == "42" {
			constant = true
		}
		if x.Kind == observe.KindCall && x.Symbol == "use" && len(x.Args) > 0 && x.Args[0].Resolved == "42" {
			folded = true
		}
	}
	if !constant || !folded {
		t.Fatalf("macro constant or fold missing: %+v", o)
	}
}

func creaderExact(t *testing.T, obs []observe.Observation, kind observe.Kind, symbol string, want int) {
	t.Helper()
	got := 0
	for _, o := range obs {
		if o.Kind == kind && o.Symbol == symbol {
			got++
		}
	}
	if got != want {
		t.Fatalf("%s %q: got %d want %d; observations: %+v", kind, symbol, got, want, obs)
	}
}

func TestCreaderIdiom(t *testing.T) {
	src := []byte("#include <x/y.h>\n#define SIZE 42\n#if 0\nvoid dead(){bad();}\n#endif\nvoid live(){ f(SIZE); }\n")
	o, e := observe.Checked(c.Reader{}).Read(context.Background(), observe.File{Path: "x.c", Lang: "c", Content: src})
	if e != nil {
		t.Fatal(e)
	}
	creaderExact(t, o, observe.KindImport, "x/y.h", 1)
	creaderExact(t, o, observe.KindConstant, "SIZE", 1)
	creaderExact(t, o, observe.KindCall, "f", 1)
	creaderExact(t, o, observe.KindCall, "bad", 0)
	for _, x := range o {
		if x.Kind == observe.KindLiteral {
			t.Fatalf("identifier emitted as literal: %+v", x)
		}
		if x.Kind == observe.KindCall && x.Symbol == "f" {
			if x.Function != "live" || len(x.Args) != 1 || x.Args[0].Resolved != "42" {
				t.Fatalf("call: %+v", x)
			}
		}
	}
}
