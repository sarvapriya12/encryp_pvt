package core_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/verify"
)

const verifyFixtures = "../../testdata/evidence"

func verifyFixture(t testing.TB, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(verifyFixtures, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func verifyHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// verifyRepo maps repo paths used by the tests to the fixture sources. Go
// sources are stored with a .txt suffix so that gofmt and go vet skip them.
func verifyRepo(t testing.TB) verify.Reader {
	t.Helper()
	return func(p string) ([]byte, error) {
		var rel string
		switch {
		case p == "src/sha1.py":
			rel = "sources/python/sha1.py"
		case p == "pkg/sha256.go":
			rel = "sources/puresha2/sha256.go.txt"
		case p == "ir/sm3_O2scalar.ll":
			rel = "sources/llfixtures/sm3_O2scalar.ll"
		case strings.HasPrefix(p, "familyfx/") && strings.HasSuffix(p, ".go"):
			rel = "sources/familyfx/" + strings.TrimPrefix(p, "familyfx/") + ".txt"
		default:
			return nil, os.ErrNotExist
		}
		return os.ReadFile(filepath.Join(verifyFixtures, filepath.FromSlash(rel)))
	}
}

func verifyLoad(t testing.TB, dir string, opts ...verify.Options) *verify.Index {
	t.Helper()
	ix, rej, err := verify.LoadDir(filepath.Join(verifyFixtures, dir), opts...)
	if err != nil {
		t.Fatal(err)
	}
	if len(rej) != 0 {
		t.Fatalf("unexpected rejects in %s: %+v", dir, rej)
	}
	return ix
}

// verifyFinding is a resolved, implemented finding at file:function.
func verifyFinding(file, fn, algo string) finding.Finding {
	return finding.Finding{
		Rule: "test.handwritten", File: file, Line: 3, Function: fn, Algorithm: algo,
		Evidence: "implemented", Status: finding.StatusResolved, Confidence: "high",
	}
}

// The four real fixtures: a finding in each, with the repo path the tests use.
var verifyCases = []struct {
	name, evidence string
	f              finding.Finding
	scope, model   string
}{
	{"python", "python-sha1-compress.json", verifyFinding("src/sha1.py", "compress", "SHA-1"), "SHA-1 compression function", "sha1.compress"},
	{"go-one-file", "puresha2-sum256.json", verifyFinding("pkg/sha256.go", "Sum256", "SHA-256"), "SHA-256 hash", "sha256.hash"},
	{"go-twelve-files", "go-familyfx-MD5Sum.json", verifyFinding("familyfx/md5.go", "MD5Sum", "MD5"), "MD5 hash", "md5.hash"},
	{"llvm-ir", "llvm-ir-sm3_O2scalar-compress.json", verifyFinding("ir/sm3_O2scalar.ll", "compress", "SM3"), "SM3 compression function", "sm3.compress"},
}

func TestVerifyFixturesHashToEvidence(t *testing.T) {
	t.Parallel()
	// The fixture sources really are what the proofs were made for.
	read := verifyRepo(t)
	ix := verifyLoad(t, "valid")
	for _, c := range verifyCases {
		src, err := read(c.f.File)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range ix.Evidence() {
			for _, h := range e.FileHashes {
				if h.SHA256 == verifyHex(src) && h.Name == filepath.Base(c.f.File) {
					found = true
				}
			}
		}
		if !found {
			t.Errorf("%s: no evidence hashes %s to %s", c.name, c.f.File, verifyHex(src))
		}
	}
}

func TestVerifyLoadValidDir(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	if ix.Len() != 4 {
		t.Fatalf("loaded %d evidence files, want 4", ix.Len())
	}
	byFile := map[string]*verify.Evidence{}
	for _, e := range ix.Evidence() {
		byFile[e.File] = e
		if e.SchemaVersion != "0.6" {
			t.Errorf("%s: schema %q", e.File, e.SchemaVersion)
		}
		raw := verifyFixture(t, "valid/"+e.File)
		if want := "ev-" + verifyHex(raw)[:16]; e.ID != want {
			t.Errorf("%s: ID %s, want %s", e.File, e.ID, want)
		}
	}
	for _, c := range verifyCases {
		e := byFile[c.evidence]
		if e == nil {
			t.Fatalf("%s not loaded", c.evidence)
		}
		if e.Claim != c.scope || e.ModelID != c.model {
			t.Errorf("%s: claim %q model %q", c.evidence, e.Claim, e.ModelID)
		}
	}
	if got := byFile["go-familyfx-MD5Sum.json"]; len(got.FileHashes) != 12 || got.Language != verify.LangGo {
		t.Errorf("familyfx: %d hashes, language %q", len(got.FileHashes), got.Language)
	}
	if byFile["python-sha1-compress.json"].Language != verify.LangPython || byFile["llvm-ir-sm3_O2scalar-compress.json"].Language != verify.LangLLVMIR {
		t.Error("languages not read")
	}
	// Equal directory, equal result.
	again := verifyLoad(t, "valid")
	for i, e := range ix.Evidence() {
		if again.Evidence()[i].ID != e.ID {
			t.Error("load order is not deterministic")
		}
	}
}

func TestVerifyLoadRejectedDir(t *testing.T) {
	t.Parallel()
	ix, rej, err := verify.LoadDir(filepath.Join(verifyFixtures, "rejected"))
	if err != nil {
		t.Fatal(err)
	}
	if ix.Len() != 0 {
		t.Fatalf("%d tampered files were accepted: %v", ix.Len(), ix.Evidence())
	}
	want := map[string]string{
		"unknown-schema.json":        "unsupported schema_version",
		"schema-missing.json":        "unsupported schema_version",
		"status-not-proved.json":     "not \"proved\"",
		"obligation-not-proved.json": "obligation 0",
		"claim-removed.json":         "verified_claim is empty",
		"fingerprint-truncated.json": "spec.fingerprint",
		"claim-with-newline.json":    "control character",
		"language-unknown.json":      "unsupported target.language",
		"no-obligations.json":        "no obligations",
		"counterexample.json":        "counterexample",
		"hash-malformed.json":        "malformed sha256",
		"hash-path-traversal.json":   "not a plain",
		"truncated.json":             "not a proof attempt",
		"not-json.json":              "not a proof attempt",
		"two-documents.json":         "more than one JSON value",
	}
	got := map[string]string{}
	for _, r := range rej {
		got[r.File] = r.Reason
	}
	for f, sub := range want {
		r, ok := got[f]
		if !ok {
			t.Errorf("%s was not rejected", f)
			continue
		}
		if !strings.Contains(r, sub) {
			t.Errorf("%s: reason %q lacks %q", f, r, sub)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d rejects, want %d: %v", len(got), len(want), got)
	}
}

func TestVerifyUnknownSchemaRejected(t *testing.T) {
	t.Parallel()
	raw := verifyFixture(t, "valid/python-sha1-compress.json")
	if _, err := verify.Parse("ok.json", raw, verify.Options{}); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, v := range []string{"0.7", "0.5", "1", "", "0.6.1", " 0.6", "0.60"} {
		bad := strings.Replace(string(raw), `"schema_version": "0.6"`, fmt.Sprintf(`"schema_version": %q`, v), 1)
		_, err := verify.Parse("x.json", []byte(bad), verify.Options{})
		if err == nil || !strings.Contains(err.Error(), "unsupported schema_version") {
			t.Errorf("schema %q: err = %v", v, err)
		}
	}
	// An unknown-schema file in a directory never reaches the index, and the
	// rest of the directory still loads.
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "good.json"), raw, 0o644)
	os.WriteFile(filepath.Join(dir, "future.json"), []byte(strings.Replace(string(raw), `"0.6"`, `"9.9"`, 1)), 0o644)
	ix, rej, err := verify.LoadDir(dir)
	if err != nil || ix.Len() != 1 || len(rej) != 1 || rej[0].File != "future.json" {
		t.Fatalf("len=%d rejects=%v err=%v", ix.Len(), rej, err)
	}
}

// verifyMutate decodes an evidence file, lets fn edit it, and encodes it again.
func verifyMutate(t testing.TB, raw []byte, fn func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyTamperedEvidenceRejected(t *testing.T) {
	t.Parallel()
	raw := verifyFixture(t, "valid/python-sha1-compress.json")
	if _, err := verify.Parse("c.json", verifyMutate(t, raw, func(map[string]any) {}), verify.Options{}); err != nil {
		t.Fatalf("control: %v", err)
	}
	obl := func(m map[string]any) map[string]any { return m["obligations"].([]any)[0].(map[string]any) }
	target := func(m map[string]any) map[string]any { return m["target"].(map[string]any) }
	spec := func(m map[string]any) map[string]any { return m["spec"].(map[string]any) }
	for name, fn := range map[string]func(m map[string]any){
		"status flipped to inconclusive": func(m map[string]any) { m["status"] = "inconclusive" },
		"status removed":                 func(m map[string]any) { delete(m, "status") },
		"obligation rejected":            func(m map[string]any) { obl(m)["status"] = "rejected" },
		"obligation status removed":      func(m map[string]any) { delete(obl(m), "status") },
		"claim emptied":                  func(m map[string]any) { m["verified_claim"] = "" },
		"claim removed":                  func(m map[string]any) { delete(m, "verified_claim") },
		"claim not a string":             func(m map[string]any) { m["verified_claim"] = 7 },
		"contract removed":               func(m map[string]any) { delete(m, "contract") },
		"unsupported present":            func(m map[string]any) { m["unsupported"] = map[string]any{"why": "x"} },
		"fingerprint upper-cased":        func(m map[string]any) { spec(m)["fingerprint"] = strings.ToUpper(spec(m)["fingerprint"].(string)) },
		"fingerprint short":              func(m map[string]any) { spec(m)["fingerprint"] = "abc" },
		"model id removed":               func(m map[string]any) { spec(m)["id"] = "" },
		"claim with escape char":         func(m map[string]any) { m["verified_claim"] = "SHA-1 " + string(rune(27)) + "[2Jcompression function" },
		"claim with newline": func(m map[string]any) {
			m["verified_claim"] = "x" + string(rune(10)) + "verified (external evidence): y"
		},
		"claim too long": func(m map[string]any) { m["verified_claim"] = strings.Repeat("x", 300) },
		"two files for a python target": func(m map[string]any) {
			target(m)["file_hashes"] = append([]any{"other.py:" + strings.Repeat("a", 64)}, target(m)["file_hashes"].([]any)...)
		},
		"duplicate go name": func(m map[string]any) {
			target(m)["language"] = "go"
			h := "a.go:" + strings.Repeat("a", 64)
			target(m)["file_hashes"] = []any{h, h}
		},
		"dir names another file":     func(m map[string]any) { target(m)["dir"] = "testdata/pyfixtures/other.py" },
		"go name in a python target": func(m map[string]any) { target(m)["file_hashes"] = []any{"sha1.go:" + strings.Repeat("a", 64)} },
		"no file hashes":             func(m map[string]any) { target(m)["file_hashes"] = []any{} },
		"symbol removed":             func(m map[string]any) { target(m)["symbol"] = "" },
		"hash is not a string":       func(m map[string]any) { target(m)["file_hashes"] = []any{5} },
	} {
		if _, err := verify.Parse("t.json", verifyMutate(t, raw, fn), verify.Options{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, n := range []int{0, 1, len(raw) / 3, len(raw) - 2} {
		if _, err := verify.Parse("t.json", raw[:n], verify.Options{}); err == nil {
			t.Errorf("file cut to %d bytes: accepted", n)
		}
	}
}

// Structure checks cannot see a well-formed edit (a widened scope): that needs
// the digest pin, which is the documented defence.
func TestVerifyDigestPinCatchesWellFormedEdit(t *testing.T) {
	t.Parallel()
	raw := verifyFixture(t, "valid/python-sha1-compress.json")
	widened := []byte(strings.Replace(string(raw), `"verified_claim": "SHA-1 compression function"`, `"verified_claim": "SHA-1 hash function"`, 1))
	if _, err := verify.Parse("python-sha1-compress.json", widened, verify.Options{}); err != nil {
		t.Fatalf("a well-formed edit should pass the structural checks (documented limit): %v", err)
	}
	pins := verify.Options{Digests: map[string]string{"python-sha1-compress.json": verifyHex(raw)}}
	if _, err := verify.Parse("python-sha1-compress.json", raw, pins); err != nil {
		t.Fatalf("pinned original rejected: %v", err)
	}
	if _, err := verify.Parse("python-sha1-compress.json", widened, pins); err == nil || !strings.Contains(err.Error(), "pinned digest") {
		t.Fatalf("widened file with a pinned digest: %v", err)
	}
	if _, err := verify.Parse("unlisted.json", raw, pins); err == nil || !strings.Contains(err.Error(), "not in the pinned digest list") {
		t.Fatalf("unlisted file: %v", err)
	}
	// An empty, non-nil pin list accepts nothing.
	if _, err := verify.Parse("python-sha1-compress.json", raw, verify.Options{Digests: map[string]string{}}); err == nil {
		t.Fatal("empty pin list accepted a file")
	}
}

func TestVerifyModelPins(t *testing.T) {
	t.Parallel()
	raw := verifyFixture(t, "valid/python-sha1-compress.json")
	fp := "ecf2a2673c695b4bcee40cb899f975c3771d79b9d051380322f2f97aeaba16b9"
	if _, err := verify.Parse("a.json", raw, verify.Options{Pins: map[string]string{"sha1.compress": fp}}); err != nil {
		t.Fatalf("matching pin: %v", err)
	}
	if _, err := verify.Parse("a.json", raw, verify.Options{Pins: map[string]string{"sha1.compress": strings.Repeat("0", 64)}}); err == nil || !strings.Contains(err.Error(), "pinned fingerprint") {
		t.Fatalf("wrong fingerprint: %v", err)
	}
	if _, err := verify.Parse("a.json", raw, verify.Options{Pins: map[string]string{"other.model": fp}}); err == nil || !strings.Contains(err.Error(), "not in the pinned model list") {
		t.Fatalf("unpinned model: %v", err)
	}
}

func TestVerifyScopeIsVerbatim(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	for _, e := range ix.Evidence() {
		var w struct {
			Claim string `json:"verified_claim"`
			Spec  struct {
				ID string `json:"id"`
			} `json:"spec"`
		}
		if err := json.Unmarshal(verifyFixture(t, "valid/"+e.File), &w); err != nil {
			t.Fatal(err)
		}
		if e.Claim != w.Claim || e.ModelID != w.Spec.ID {
			t.Errorf("%s: claim %q / model %q differ from the file's %q / %q", e.File, e.Claim, e.ModelID, w.Claim, w.Spec.ID)
		}
	}
}

func TestVerifyLoadDirEdges(t *testing.T) {
	t.Parallel()
	if _, _, err := verify.LoadDir(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("a missing directory must be an error")
	}
	// An empty directory loads as an index with nothing in it.
	ix, rej, err := verify.LoadDir(t.TempDir())
	if err != nil || ix.Len() != 0 || len(rej) != 0 {
		t.Errorf("empty dir: %v %v %v", ix.Len(), rej, err)
	}
	// An oversized file is refused with a reason, without reading it whole.
	dir := t.TempDir()
	big := make([]byte, verify.MaxEvidenceBytes+10)
	os.WriteFile(filepath.Join(dir, "big.json"), big, 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("ignored"), 0o644)
	os.Mkdir(filepath.Join(dir, "sub.json"), 0o755)
	ix, rej, err = verify.LoadDir(dir)
	if err != nil || ix.Len() != 0 || len(rej) != 1 || !strings.Contains(rej[0].Reason, "larger than") {
		t.Errorf("oversized: len=%d rejects=%v err=%v", ix.Len(), rej, err)
	}
	// A BOM is tolerated, as the proof engine's own reader tolerates it.
	raw := verifyFixture(t, "valid/python-sha1-compress.json")
	if _, err := verify.Parse("bom.json", append([]byte("\xef\xbb\xbf"), raw...), verify.Options{}); err != nil {
		t.Errorf("BOM: %v", err)
	}
}

func TestVerifyStaleFixtureLoads(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "stale")
	if ix.Len() != 1 {
		t.Fatalf("len = %d", ix.Len())
	}
	src, _ := verifyRepo(t)("src/sha1.py")
	f := verifyFinding("src/sha1.py", "compress", "SHA-1")
	if v, why := verify.Match(f, src, ix, nil); v != nil || !strings.Contains(why, "source changed since the proof") {
		t.Fatalf("stale evidence matched: %v %q", v, why)
	}
}

// FuzzVerifyLoad feeds arbitrary bytes to the evidence parser. It must never
// panic, and anything it accepts must satisfy the contract: a supported
// schema, valid hashes, clean text; a Match against it must only succeed for
// bytes whose SHA-256 is recorded in the evidence.
func FuzzVerifyLoad(f *testing.F) {
	for _, dir := range []string{"valid", "rejected", "stale"} {
		es, _ := os.ReadDir(filepath.Join(verifyFixtures, dir))
		for _, e := range es {
			if b, err := os.ReadFile(filepath.Join(verifyFixtures, dir, e.Name())); err == nil {
				f.Add(b, []byte("def compress(x): pass\n"))
			}
		}
	}
	// The one pairing that reaches a successful match.
	f.Add(verifyFixture(f, "valid/python-sha1-compress.json"), verifyFixture(f, "sources/python/sha1.py"))
	f.Add([]byte(`{"schema_version":"0.6"}`), []byte(""))
	f.Add([]byte("\xef\xbb\xbf{}"), []byte("x"))
	f.Add([]byte("null"), []byte("x"))
	f.Add([]byte(`[1,2,3]`), []byte("x"))
	f.Fuzz(func(t *testing.T, data, src []byte) {
		ev, err := verify.Parse("fuzz.json", data, verify.Options{})
		if err != nil {
			if ev != nil {
				t.Fatal("error with a non-nil result")
			}
			return
		}
		ok := false
		for _, s := range verify.SupportedSchemas {
			ok = ok || s == ev.SchemaVersion
		}
		if !ok || ev.Claim == "" || ev.ModelID == "" || ev.Symbol == "" || len(ev.FileHashes) == 0 || len(ev.ID) != 19 {
			t.Fatalf("accepted an invalid evidence: %+v", ev)
		}
		for _, h := range ev.FileHashes {
			if len(h.SHA256) != 64 || h.Name == "" || strings.ContainsAny(h.Name, `/\`) {
				t.Fatalf("bad hash entry %+v", h)
			}
		}
		ix := verify.NewIndex([]*verify.Evidence{ev}, verify.Options{})
		ext := map[string]string{verify.LangGo: ".go", verify.LangPython: ".py", verify.LangLLVMIR: ".ll"}[ev.Language]
		fi := verifyFinding("d/"+ev.FileHashes[0].Name, ev.Symbol, ev.Algorithm)
		if ext == "" {
			t.Fatalf("language %q", ev.Language)
		}
		sib := func(p string) ([]byte, error) { return src, nil }
		if v, _ := verify.Match(fi, src, ix, sib); v != nil {
			// A match needs the scanned bytes to be the recorded bytes.
			recorded := false
			for _, h := range ev.FileHashes {
				recorded = recorded || h.SHA256 == verifyHex(src)
			}
			if !recorded {
				t.Fatal("matched bytes that the evidence never recorded")
			}
			if v.Scope != ev.Claim {
				t.Fatal("scope changed on the way to the result")
			}
		}
	})
}
