package core_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// scanengReader is a synthetic reader: every line of a file is "SYMBOL [literal]"
// and becomes a call observation at that line.
func scanengReader() observe.Reader {
	return observe.ReaderFunc(func(ctx context.Context, f observe.File) ([]observe.Observation, error) {
		if strings.Contains(string(f.Content), "BOOM") {
			return nil, errors.New("synthetic failure")
		}
		var obs []observe.Observation
		imported := map[string]bool{}
		for i, line := range strings.Split(string(f.Content), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			o := f.New(observe.KindCall, i+1, 1)
			o.Symbol, o.Function, o.Raw = fields[0], "fn", line
			for _, a := range fields[1:] {
				o.Args = append(o.Args, scanengLit(a))
			}
			obs = append(obs, o)
			// the real readers only qualify a name through an import: give it one
			if k := strings.LastIndex(o.Symbol, "."); k > 0 && !imported[o.Symbol[:k]] {
				imported[o.Symbol[:k]] = true
				imp := f.New(observe.KindImport, 1, 0)
				imp.Symbol = o.Symbol[:k]
				obs = append(obs, imp)
			}
		}
		if strings.Contains(string(f.Content), "INVALID") {
			obs = append(obs, observe.Observation{Kind: "nonsense", Lang: f.Lang, File: f.Path, Line: 1})
		}
		return obs, nil
	})
}

func scanengTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scanengRun(t *testing.T, dir string, rd observe.Reader, opts scan.Options) *scan.Result {
	t.Helper()
	opts.Walk.Git = walk.GitOff
	res, err := scan.Run(context.Background(), dir, scanengKB(t), rd, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	return res
}

func scanengBytes(t *testing.T, res *scan.Result) string {
	t.Helper()
	var b bytes.Buffer
	if err := finding.Encode(&b, res.Document); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestScanengRunPipeline(t *testing.T) {
	dir := scanengTree(t, map[string]string{
		"app/a.go":        "crypto/md5.Sum\ncrypto/sha256.New\nnot/bound.Call\n",
		"app/a_test.go":   "crypto/md5.Sum\n",
		"vendor/lib/c.go": "crypto/md5.Sum\n",
		"app/d.rs":        "crypto/md5.Sum\n",
		"app/e.py":        "hashlib.new sha1\nhashlib.new algo\n",
		"app/f.bin.go":    "crypto/md5.Sum\x00\x01\n",
		"README.md":       "crypto/md5.Sum\n",
		"app/INVALID.go":  "crypto/md5.Sum\nINVALID\n",
		"app/BOOM.go":     "BOOM\n",
	})
	rd := observe.Readers{"go": scanengReader(), "python": scanengReader()}
	res := scanengRun(t, dir, rd, scan.Options{})
	st := res.Stats
	if st.FilesSeen != 9 || st.Skipped["no-reader"] != 2 || st.NoReader["rust"] != 1 || st.Skipped["binary"] != 1 ||
		st.Skipped["reader-error"] != 1 || st.InvalidObservations != 1 {
		t.Fatalf("stats: %+v", st)
	}
	if st.FilesRead != st.FilesSeen-st.Skipped["no-reader"]-st.Skipped["binary"]-st.Skipped["reader-error"]-st.Skipped["unclassified"] {
		t.Errorf("files read: %+v", st)
	}
	if st.Total != len(res.Document.Findings) || st.Findings["resolved"]+st.Findings["unknown"]+st.Findings["ambiguous"] != st.Total {
		t.Errorf("finding counts: %+v", st)
	}
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "BOOM.go") || strings.Contains(res.Warnings[0], dir) {
		t.Errorf("warnings: %v", res.Warnings)
	}
	ctxOf := map[string]string{}
	status := map[string]string{}
	for _, f := range res.Document.Findings {
		if strings.HasPrefix(f.File, "app/a") || strings.HasPrefix(f.File, "vendor") {
			ctxOf[f.File] = f.Context
		}
		if f.File == "app/e.py" {
			status[f.Algorithm+f.Status] = f.Rule
		}
		if filepath.IsAbs(f.File) || strings.Contains(f.File, `\`) || f.Fingerprint == "" {
			t.Errorf("bad finding %+v", f)
		}
	}
	if ctxOf["app/a.go"] != "security" || ctxOf["app/a_test.go"] != "test" || ctxOf["vendor/lib/c.go"] != "vendored" {
		t.Errorf("contexts: %v", ctxOf)
	}
	if status["SHA-1resolved"] != "py-hashlib-new" || status["unknown"] == "" {
		t.Errorf("python findings: %v", status)
	}
	for _, f := range res.Document.Findings {
		if f.File == "app/d.rs" || f.File == "README.md" {
			t.Errorf("a file without a reader produced %+v", f)
		}
	}
}

func TestScanengRunDeterministicAcrossWorkers(t *testing.T) {
	files := map[string]string{}
	for i := 0; i < 40; i++ {
		files[fmt.Sprintf("d%d/f%d.go", i%5, i)] = "crypto/md5.Sum\ncrypto/rsa.GenerateKey x 1024\n"
	}
	dir := scanengTree(t, files)
	rd := observe.Readers{"go": scanengReader()}
	one := scanengBytes(t, scanengRun(t, dir, rd, scan.Options{Workers: 1}))
	many := scanengBytes(t, scanengRun(t, dir, rd, scan.Options{Workers: 8}))
	if one != many {
		t.Fatal("output depends on the number of workers")
	}
	if again := scanengBytes(t, scanengRun(t, dir, rd, scan.Options{Workers: 3})); again != one {
		t.Fatal("output is not repeatable")
	}
	if strings.Count(one, `"rule"`) != 80 {
		t.Fatalf("want 80 findings:\n%.400s", one)
	}
}

func TestScanengRunPathPrefixAndFingerprintStability(t *testing.T) {
	dir := scanengTree(t, map[string]string{"app/a.go": "crypto/md5.Sum\n"})
	res := scanengRun(t, dir, observe.Readers{"go": scanengReader()}, scan.Options{PathPrefix: `go\`})
	if f := res.Document.Findings[0]; f.File != "go/app/a.go" {
		t.Fatalf("prefix: %+v", f)
	}
	// The same code a few lines lower keeps its fingerprint.
	a := scanengRun(t, scanengTree(t, map[string]string{"app/a.go": "crypto/md5.Sum\n"}), observe.Readers{"go": scanengReader()}, scan.Options{})
	b := scanengRun(t, scanengTree(t, map[string]string{"app/a.go": "\n\n\n\ncrypto/md5.Sum\n"}), observe.Readers{"go": scanengReader()}, scan.Options{})
	if a.Document.Findings[0].Line == b.Document.Findings[0].Line || a.Document.Findings[0].Fingerprint != b.Document.Findings[0].Fingerprint {
		t.Fatalf("%+v vs %+v", a.Document.Findings[0], b.Document.Findings[0])
	}
}

func TestScanengRunEmptyAndCancelled(t *testing.T) {
	dir := scanengTree(t, map[string]string{"a.txt": "hello\n"})
	res := scanengRun(t, dir, scan.DefaultReaders(), scan.Options{})
	if res.Document.Findings == nil || res.Stats.Total != 0 {
		t.Fatalf("an empty scan has an empty (not null) findings list: %+v", res)
	}
	var b bytes.Buffer
	_ = finding.Encode(&b, res.Document)
	if !strings.Contains(b.String(), `"findings": []`) {
		t.Errorf("json: %s", b.String())
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := scan.Run(ctx, dir, scanengKB(t), scan.DefaultReaders(), scan.Options{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled scan: %v", err)
	}
	if _, err := scan.Run(context.Background(), filepath.Join(dir, "missing"), scanengKB(t), scan.DefaultReaders(), scan.Options{}); err == nil {
		t.Error("a missing root is an error")
	}
}

func TestScanengRunStrictRejectsBadReader(t *testing.T) {
	dir := scanengTree(t, map[string]string{"a.go": "x\n"})
	bad := observe.ReaderFunc(func(ctx context.Context, f observe.File) ([]observe.Observation, error) {
		return []observe.Observation{{Kind: observe.KindCall, Lang: "go", File: "other.go", Line: 1, Symbol: "x"}}, nil
	})
	res := scanengRun(t, dir, observe.Readers{"go": bad}, scan.Options{Strict: true})
	if res.Stats.Skipped["reader-error"] != 1 || len(res.Warnings) != 1 {
		t.Fatalf("%+v %v", res.Stats, res.Warnings)
	}
}

func TestScanengRunDefaultReadersOnRealSyntax(t *testing.T) {
	dir := scanengTree(t, map[string]string{
		"main.go": "package main\n\nimport \"crypto/md5\"\n\nfunc f(d []byte) { _ = md5.Sum(d) }\n",
		"h.py":    "import hashlib\nhashlib.md5(b'x')\n",
		"A.java":  "import java.security.MessageDigest;\nclass A { void f() throws Exception { MessageDigest.getInstance(\"MD5\"); } }\n",
	})
	// Bindings for the real readers' symbols, added to the synthetic KB.
	kb := scanengKB(t,
		scanengBind("py-md5", "python", "hashlib", "md5", "hash", scanengEntity("MD5"), ""),
		scanengBind("java-md", "java", "java.security", "MessageDigest.getInstance", "hash", scanengFrom(0, "name"), ""))
	opts := scan.Options{}
	opts.Walk.Git = walk.GitOff
	res, err := scan.Run(context.Background(), dir, kb, scan.DefaultReaders(), opts)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, f := range res.Document.Findings {
		got[f.File] = f.Algorithm + "@" + fmt.Sprint(f.Line)
	}
	if got["main.go"] != "MD5@5" || got["h.py"] != "MD5@2" || got["A.java"] != "MD5@2" {
		t.Fatalf("%v", got)
	}
}

func TestScanengFailOn(t *testing.T) {
	mk := func(flags []string, status, ctx string) finding.Finding {
		return finding.Finding{Rule: "r", File: "a", Line: 1, Status: status, Context: ctx, Flags: flags, Algorithm: map[bool]string{true: "X", false: ""}[status == "resolved"]}
	}
	fs := []finding.Finding{
		mk([]string{"weak"}, "resolved", "security"),
		mk([]string{"quantum-vulnerable"}, "resolved", "security"),
		mk([]string{"deprecated"}, "resolved", "test"),
		mk([]string{"weak"}, "unknown", "security"),
		mk(nil, "resolved", "security"),
	}
	for level, want := range map[string]int{"none": 0, "": 0, "weak": 1, "quantum": 2} {
		if got := scan.FailOn(fs, level); got != want {
			t.Errorf("%q: %d, want %d", level, got, want)
		}
	}
}
