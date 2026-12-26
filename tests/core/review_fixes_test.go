package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/export"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/lexical"
	"encrypinv/internal/core/readers/php"
	"encrypinv/internal/core/resolve"
	"encrypinv/internal/core/scan"
)

// Item 1: a wrapper calling another wrapper with a literal algorithm must not
// lose the literal finding when the outer wrapper is called elsewhere.
func TestReviewFix1WrapperCallingWrapperWithLiteral(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveTree(t, map[string]string{
		"lib.py": `import hashlib

def h(alg, d):
    return hashlib.new(alg, d)

def f(kind, x):
    h('md5', x)
    return h(kind, x)
`,
		"main.py": `from lib import f

f('sha256', b'data')
`,
	}), scan.Options{})

	// f('sha256', b'data') at main.py:3 should resolve to SHA-256.
	resolveWant(t, resolveOne(t, res, "main.py", 3), "resolved", "SHA-256")
	// h('md5', x) at lib.py:7 must still report MD5.
	resolveWant(t, resolveOne(t, res, "lib.py", 7), "resolved", "MD5")
	// h(kind, x) at lib.py:8 should be folded (no unresolved finding at lib.py:8).
	if fs := resolveAt(res, "lib.py", 8); len(fs) != 0 {
		t.Errorf("folded nested wrapper call at lib.py:8 still reported: %+v", fs)
	}
}

// Item 2: foldedAt/loneAt must not delete an unrelated call at the same
// line:col in another file when a wrapper composes a sink from another file.
func TestReviewFix2FoldedAtKeyedByFileAndIsSink(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveTree(t, map[string]string{
		"inner.py": `import hashlib

def inner_hash(alg, data):
    return hashlib.new(alg, data)
`,
		"outer.py": `import hashlib
from inner import inner_hash
def unrelated():
    return hashlib.new('md5', b'x')
def outer_hash(alg, data):
    return inner_hash(alg, data)
`,
		"main.py": `from outer import outer_hash

outer_hash('sha256', b'y')
`,
	}), scan.Options{})

	// outer.py:4 has hashlib.new('md5', b'x') at the exact same line:col as inner.py:4.
	// It must NOT be deleted by outer_hash's composed sink from inner.py:4.
	resolveWant(t, resolveOne(t, res, "outer.py", 4), "resolved", "MD5")
}

// Item 3: typed variable declarations (TypeScript, Rust) must record the
// declared variable name, not the type name.
func TestReviewFix3TypedLetAssignment(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveTree(t, map[string]string{
		"app.ts": `import * as crypto from 'crypto';

function run(s: boolean) {
    let alg: string = 'sha1';
    if (s) {
        alg = 'sha256';
    }
    return crypto.createHash(alg);
}
`,
	}), scan.Options{})

	f := resolveOne(t, res, "app.ts", 8)
	if f.Status != "ambiguous" {
		t.Fatalf("status = %q, want ambiguous: %+v", f.Status, f)
	}
	got := resolveCandidates(f)
	if len(got) != 2 || got[0] != "SHA-1" || got[1] != "SHA-256" {
		t.Errorf("candidates = %v, want [SHA-1 SHA-256]", got)
	}
}

// Item 4: typed PHP parameters must take the $ identifier (not the type), and
// PHP .= must be recorded as a compound assignment so flow doesn't keep a stale value.
func TestReviewFix4PHPTypedParamAndConcatAssign(t *testing.T) {
	t.Parallel()

	obs, err := php.New().Read(context.Background(), observe.File{
		Path: "lib.php",
		Lang: "php",
		Content: []byte(`<?php
function my_hash(string $alg = null, ?string $data = '') {
    return hash($alg, $data);
}
`),
	})
	if err != nil {
		t.Fatal(err)
	}
	var defArgs []string
	for _, o := range obs {
		if o.Kind == observe.KindDefinition && o.Symbol == "my_hash" {
			for _, a := range o.Args {
				defArgs = append(defArgs, a.Value)
			}
		}
	}
	if len(defArgs) != 2 || defArgs[0] != "$alg" || defArgs[1] != "$data" {
		t.Errorf("my_hash params = %v, want [$alg $data]", defArgs)
	}

	res := resolveScan(t, resolveTree(t, map[string]string{
		"concat.php": `<?php
function f($suffix) {
    $alg = 'sha256';
    $alg .= $suffix;
    return hash($alg, 'hello');
}
`,
	}), scan.Options{})

	// concat.php:5 must NOT resolve to SHA-256 alone because .= modified $alg.
	f := resolveOne(t, res, "concat.php", 5)
	if f.Status == "resolved" && f.Algorithm == "SHA-256" {
		t.Errorf("concat.php:5 kept stale SHA-256 across .=: %+v", f)
	}
}

// Item 5: collectTypes must not be quadratic on a one-line minified file.
//
// A wall-clock limit is flaky (race detector, coverage, a busy CI machine), so
// the test compares how the time grows: twice the statements must cost about
// twice the time. Quadratic code costs four times, every time. A busy machine
// can push one measurement over the line, so a run that looks too steep is
// measured again (up to four times) and passes at the first sound ratio; a
// quadratic collectTypes never produces one.
func TestReviewFix5MinifiedOneLineCollectTypes(t *testing.T) {
	eng := scan.NewEngine(scan.NewIndex(resolveKB(t)), scan.MatchOptions{})
	timeIt := func(obs []observe.Observation) time.Duration {
		best := time.Duration(1<<63 - 1)
		for range 3 {
			runtime.GC()
			start := time.Now()
			_, _ = eng.MatchAndLeadsFile(obs, "")
			if d := time.Since(start); d < best {
				best = d
			}
		}
		return best
	}
	const n = 12000
	small, large := minifiedOneLineObservations(n), minifiedOneLineObservations(2*n)
	var ratio float64
	for attempt := 1; attempt <= 4; attempt++ {
		ts, tl := timeIt(small), timeIt(large)
		t.Logf("attempt %d: %d statements %v, %d statements %v", attempt, n, ts, 2*n, tl)
		if ts < 5*time.Millisecond {
			return // too fast to measure growth; nothing quadratic can hide here
		}
		// Linear is 2x, quadratic is 4x. 3.2x leaves room for noise on both sides.
		if ratio = float64(tl) / float64(ts); ratio <= 3.2 {
			return
		}
	}
	t.Errorf("MatchAndLeadsFile on one-line JS: doubling %d statements multiplied the time by %.1f in all four attempts (linear is 2, quadratic is 4): collectTypes looks quadratic", n, ratio)
}

func minifiedOneLineObservations(statements int) []observe.Observation {
	obs := make([]observe.Observation, 0, 2*statements)
	col := 1
	for i := range statements {
		assignRaw := fmt.Sprintf("var v%d=fn%d()", i, i)
		obs = append(obs,
			observe.Observation{
				Lang: "javascript", File: "bundle.min.js", Line: 1, Col: col,
				Kind: observe.KindAssignment, Symbol: fmt.Sprintf("v%d", i), Raw: assignRaw,
			},
			observe.Observation{
				Lang: "javascript", File: "bundle.min.js", Line: 1, Col: col + len(fmt.Sprintf("var v%d=", i)),
				Kind: observe.KindCall, Symbol: fmt.Sprintf("fn%d", i), Raw: fmt.Sprintf("fn%d()", i),
			},
		)
		col += len(assignRaw) + 1
	}
	return obs
}

// Item 6: PBEKeySpec and ECGenParameterSpec must report iteration counts and
// curve names without creating duplicate findings for one operation.
func TestReviewFix6JavaParamSpecBindings(t *testing.T) {
	t.Parallel()
	res := fixesScanAndAdvise(t, map[string]string{
		"Standalone.java": `import javax.crypto.spec.PBEKeySpec;
import java.security.spec.ECGenParameterSpec;

class Standalone {
    void f(char[] pw, byte[] salt) {
        new PBEKeySpec(pw, salt, 500, 256);
        new ECGenParameterSpec("secp256r1");
    }
}
`,
		"Combined.java": `import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

class Combined {
    void pbe(char[] pw, byte[] salt) throws Exception {
        SecretKeyFactory f = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        PBEKeySpec spec = new PBEKeySpec(pw, salt, 500, 256);
        f.generateSecret(spec);
    }
    void ec() throws Exception {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
    }
}
`,
	})

	pbe := resolveOne(t, res, "Standalone.java", 6)
	if pbe.Iterations != 500 {
		t.Errorf("Standalone.java:6 Iterations = %d, want 500", pbe.Iterations)
	}
	hasMinIter := false
	for _, v := range pbe.Policy {
		if v.Rule == "nist-pbe-min-iterations" {
			hasMinIter = true
		}
	}
	if !hasMinIter {
		t.Errorf("Standalone.java:6 missing nist-pbe-min-iterations policy verdict: %+v", pbe.Policy)
	}

	ec := resolveOne(t, res, "Standalone.java", 7)
	if ec.Algorithm != "P-256" {
		t.Errorf("Standalone.java:7 Algorithm = %q, want P-256", ec.Algorithm)
	}

	// Combined.java: pbe() should have 1 kdf finding for the PBE operation (not duplicate PBEKeySpec + SecretKeyFactory),
	// carrying Iterations = 500.
	var pbeFindings []string
	var pbeIters int
	for _, f := range res.Document.Findings {
		if f.File == "Combined.java" && f.Function == "pbe" && f.Kind == "crypto-operation" && f.Role == "kdf" {
			pbeFindings = append(pbeFindings, fmt.Sprintf("%s:%d(%s)", f.Rule, f.Line, f.Algorithm))
			if f.Iterations == 500 {
				pbeIters = f.Iterations
			}
		}
	}
	if len(pbeFindings) != 1 || pbeIters != 500 {
		t.Errorf("Combined.java pbe() kdf findings = %v (iters=%d), want 1 finding with Iterations=500", pbeFindings, pbeIters)
	}

	// Combined.java: ec() should have 1 finding for the EC operation, carrying Curve = P-256.
	var ecFindings []string
	var ecCurve string
	for _, f := range res.Document.Findings {
		if f.File == "Combined.java" && f.Function == "ec" && f.Kind == "crypto-operation" {
			ecFindings = append(ecFindings, fmt.Sprintf("%s:%d(%s)", f.Rule, f.Line, f.Algorithm))
			if f.Curve == "P-256" {
				ecCurve = f.Curve
			}
		}
	}
	if len(ecFindings) != 1 || ecCurve != "P-256" {
		t.Errorf("Combined.java ec() findings = %v (curve=%q), want 1 finding with Curve=P-256", ecFindings, ecCurve)
	}
}

// Item 7: a lone apostrophe (Haskell, Clojure, unrecognised comments) must not
// open a quote that hides all later calls.
func TestReviewFix7LexicalLoneApostrophe(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		lang, code string
		wantLine   int
	}{
		{"haskell", "-- don't ignore\nlet x' = 1\nCrypto.hash(x')\n", 3},
		{"clojure", "(def s 'quoted)\nCrypto.hash(x)\n", 2},
		{"kotlin", "// don't break\nCrypto.hash(x)\n", 2},
	} {
		obs, err := lexical.New().Read(context.Background(), observe.File{
			Path: "x", Lang: tc.lang, Content: []byte(tc.code),
		})
		if err != nil {
			t.Fatal(err)
		}
		if len(obs) != 1 || obs[0].Line != tc.wantLine {
			t.Errorf("%s: observations = %+v, want 1 call at line %d", tc.lang, obs, tc.wantLine)
		}
	}
}

// Item 8: expandWrappers must be deterministic across runs.
func TestReviewFix8ExpandWrappersDeterministic(t *testing.T) {
	t.Parallel()
	sinks := stubSinks{"python": {"hashlib.new": {{Arg: 0}}}}
	var sums []*resolve.FileSummary
	for i := range 70 {
		name := fmt.Sprintf("w%02d", i)
		sums = append(sums, &resolve.FileSummary{
			Lang: "python",
			File: fmt.Sprintf("%s.py", name),
			Defs: []*resolve.Def{{
				Lang: "python", File: fmt.Sprintf("%s.py", name), Line: 1, Col: 1,
				Name: name, Function: name, Params: []string{"alg"},
				Sinks: []resolve.SinkCall{{
					Obs: observe.Observation{
						Lang: "python", File: fmt.Sprintf("%s.py", name), Line: 2, Col: 5,
						Kind: observe.KindCall, Symbol: "hashlib.new",
						Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: "alg"}},
					},
					Flows: []resolve.Flow{{ArgIdx: 0, ParamIdx: 0}},
					Hops:  1,
				}},
			}},
		})
	}
	var calls []observe.Observation
	for i := range 70 {
		calls = append(calls, observe.Observation{
			Lang: "python", File: "outer.py", Line: 2 + i, Col: 5,
			Kind: observe.KindCall, Symbol: fmt.Sprintf("w%02d", i), Function: "outer",
			Args: []observe.Arg{{Kind: observe.ArgIdentifier, Value: "alg"}},
		})
	}
	sums = append(sums, &resolve.FileSummary{
		Lang: "python",
		File: "outer.py",
		Defs: []*resolve.Def{{
			Lang: "python", File: "outer.py", Line: 1, Col: 1,
			Name: "outer", Function: "outer", Params: []string{"alg"},
			Calls: calls,
		}},
	})
	callObs := []observe.Observation{{
		Lang: "python", File: "main.py", Line: 1, Col: 1,
		Kind: observe.KindCall, Symbol: "outer",
		Args: []observe.Arg{{Kind: observe.ArgLiteral, Value: "md5"}},
	}}

	var first string
	for run := range 20 {
		repo := resolve.NewRepo(sums, resolve.RepoOptions{Sinks: sinks})
		out, _ := repo.Rewrite(callObs)
		var b strings.Builder
		for _, o := range out {
			fmt.Fprintf(&b, "%s:%d:%s;", o.Via, o.Line, o.Symbol)
		}
		if run == 0 {
			first = b.String()
		} else if b.String() != first {
			t.Fatalf("expandWrappers non-deterministic on run %d:\ngot:  %s\nwant: %s", run, b.String(), first)
		}
	}
}

type stubSinks map[string]map[string][]resolve.ArgRead

func (s stubSinks) Reads(lang, symbol string, _ ...string) []resolve.ArgRead {
	return s[lang][symbol]
}

// Item 9: CBOM and SARIF must label unmodeled-call leads by Lead.Kind rather
// than as dependency leads.
func TestReviewFix9ExportLeadLabelsByKind(t *testing.T) {
	t.Parallel()
	doc := finding.Document{
		Schema: finding.SchemaVersion,
		Leads: []finding.Lead{
			{File: "go.mod", Line: 5, Kind: finding.LeadLibraryImport, Algorithm: "OpenSSL", Detail: "dependency OpenSSL"},
			{File: "app.py", Line: 12, Kind: finding.LeadUnmodeledCall, Symbol: "Crypto.foo", Count: 2, Detail: "unmodeled call Crypto.foo"},
		},
	}

	var cbomBuf bytes.Buffer
	if err := export.CBOM(&cbomBuf, resolveKB(t), doc, "test"); err != nil {
		t.Fatal(err)
	}
	var cbom map[string]any
	if err := json.Unmarshal(cbomBuf.Bytes(), &cbom); err != nil {
		t.Fatal(err)
	}
	props := cbom["metadata"].(map[string]any)["properties"].([]any)
	var gotDep, gotUnmodeled int
	for _, raw := range props {
		p := raw.(map[string]any)
		name := p["name"].(string)
		val := p["value"].(string)
		if name == "encrypp-inv:dependencyLead" {
			gotDep++
			if strings.Contains(val, "unmodeled call") {
				t.Errorf("CBOM labeled unmodeled-call as dependencyLead: %s", val)
			}
		}
		if name == "encrypp-inv:unmodeledCallLead" {
			gotUnmodeled++
		}
	}
	if gotDep != 1 || gotUnmodeled != 1 {
		t.Errorf("CBOM lead counts: dependencyLead=%d unmodeledCallLead=%d, want 1 and 1", gotDep, gotUnmodeled)
	}

	var sarifBuf bytes.Buffer
	if _, err := export.SARIF(&sarifBuf, doc, "test"); err != nil {
		t.Fatal(err)
	}
	var sarif map[string]any
	if err := json.Unmarshal(sarifBuf.Bytes(), &sarif); err != nil {
		t.Fatal(err)
	}
	runProps := sarif["runs"].([]any)[0].(map[string]any)["properties"].(map[string]any)
	depLeads, _ := runProps["encrypp-inv:dependencyLeads"].([]any)
	unmodeledLeads, _ := runProps["encrypp-inv:unmodeledCallLeads"].([]any)
	if len(depLeads) != 1 || len(unmodeledLeads) != 1 {
		t.Errorf("SARIF leads: dependencyLeads=%d unmodeledCallLeads=%d, want 1 and 1", len(depLeads), len(unmodeledLeads))
	}
}
