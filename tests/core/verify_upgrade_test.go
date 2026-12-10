package core_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/verify"
)

func TestVerifyValidEvidenceUpgradesFinding(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	read := verifyRepo(t)
	for _, c := range verifyCases {
		fs := []finding.Finding{c.f}
		finding.Finalize(fs)
		fp := fs[0].Fingerprint
		rep := verify.Upgrade(fs, read, ix)
		if len(rep.Upgraded) != 1 || fs[0].Evidence != "verified" {
			t.Fatalf("%s: report %+v finding %+v", c.name, rep, fs[0])
		}
		v := rep.Upgraded[0].Verified
		if v.Scope != c.scope || v.ModelID != c.model || v.SchemaVersion != "0.6" || !strings.HasPrefix(v.EvidenceID, "ev-") {
			t.Errorf("%s: verified = %+v", c.name, v)
		}
		// The evidence id, model and scope are in the finding, scope verbatim and last.
		for _, want := range []string{v.EvidenceID, "model=" + c.model, "schema=0.6", "verified (external evidence)"} {
			if !strings.Contains(fs[0].Detail, want) {
				t.Errorf("%s: detail %q lacks %q", c.name, fs[0].Detail, want)
			}
		}
		if !strings.HasSuffix(fs[0].Detail, "scope="+c.scope) {
			t.Errorf("%s: detail %q does not end with the verbatim scope %q", c.name, fs[0].Detail, c.scope)
		}
		// The result is still a valid finding with an unchanged fingerprint.
		if p := fs[0].Validate(); len(p) != 0 {
			t.Errorf("%s: upgraded finding invalid: %v", c.name, p)
		}
		again := []finding.Finding{fs[0]}
		finding.Finalize(again)
		if again[0].Fingerprint != fp {
			t.Errorf("%s: fingerprint changed by the upgrade", c.name)
		}
		// Upgrading twice is the same as upgrading once.
		detail := fs[0].Detail
		verify.Upgrade(fs, read, ix)
		if fs[0].Detail != detail {
			t.Errorf("%s: second upgrade changed the detail: %q", c.name, fs[0].Detail)
		}
	}
}

func TestVerifyUpgradeKeepsExistingDetail(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	f := verifyCases[0].f
	f.Detail = "found by rotate pattern"
	fs := []finding.Finding{f}
	verify.Upgrade(fs, verifyRepo(t), ix)
	if !strings.HasPrefix(fs[0].Detail, "found by rotate pattern; verified (external evidence)") {
		t.Errorf("detail = %q", fs[0].Detail)
	}
}

func TestVerifyModifiedSourceDoesNotUpgrade(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	orig := verifyRepo(t)
	edits := map[string]func([]byte) []byte{
		"one byte flipped": func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)/2] ^= 1; return c },
		"appended newline": func(b []byte) []byte { return append(append([]byte(nil), b...), '\n') },
		"CRLF conversion":  func(b []byte) []byte { return []byte(strings.ReplaceAll(string(b), "\n", "\r\n")) },
		"BOM added":        func(b []byte) []byte { return append([]byte("\xef\xbb\xbf"), b...) },
		"emptied":          func(b []byte) []byte { return nil },
	}
	for _, c := range verifyCases {
		for en, edit := range edits {
			read := func(p string) ([]byte, error) {
				b, err := orig(p)
				if err != nil || p != c.f.File {
					return b, err
				}
				return edit(b), nil
			}
			fs := []finding.Finding{c.f}
			rep := verify.Upgrade(fs, read, ix)
			if fs[0].Evidence != "implemented" || fs[0].Detail != "" || len(rep.Upgraded) != 0 {
				t.Errorf("%s / %s: modified source was upgraded: %+v", c.name, en, fs[0])
			}
			if len(rep.Skipped) != 1 || !rep.Skipped[0].Stale || !strings.Contains(rep.Skipped[0].Reason, "source changed since the proof") {
				t.Errorf("%s / %s: not reported as stale: %+v", c.name, en, rep.Skipped)
			}
		}
	}
}

func TestVerifyEvidenceCoversWholeGoPackage(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	orig := verifyRepo(t)
	f := verifyCases[2].f // familyfx/md5.go, proved together with 11 other files
	for _, sibling := range []string{"familyfx/sha256.go", "familyfx/hashes.go", "familyfx/ascon.go"} {
		read := func(p string) ([]byte, error) {
			b, err := orig(p)
			if p == sibling && err == nil {
				b = append(append([]byte(nil), b...), []byte("\n// edit\n")...)
			}
			return b, err
		}
		fs := []finding.Finding{f}
		rep := verify.Upgrade(fs, read, ix)
		if fs[0].Evidence != "implemented" || len(rep.Skipped) != 1 || !rep.Skipped[0].Stale || !strings.Contains(rep.Skipped[0].Reason, sibling[len("familyfx/"):]) {
			t.Errorf("edit in %s: %+v %+v", sibling, fs[0], rep)
		}
	}
	// A sibling that cannot be read fails closed.
	missing := func(p string) ([]byte, error) {
		if p == "familyfx/sm3.go" {
			return nil, errors.New("gone")
		}
		return orig(p)
	}
	fs := []finding.Finding{f}
	if verify.Upgrade(fs, missing, ix); fs[0].Evidence != "implemented" {
		t.Error("an unreadable sibling still verified")
	}
	// Match without a way to read siblings never verifies multi-file evidence.
	src, _ := orig(f.File)
	if v, why := verify.Match(f, src, ix, nil); v != nil || !strings.Contains(why, "no way to read") {
		t.Errorf("nil sibling reader: %v %q", v, why)
	}
	// All twelve intact: verified (control).
	fs = []finding.Finding{f}
	if verify.Upgrade(fs, orig, ix); fs[0].Evidence != "verified" {
		t.Error("control failed")
	}
}

func TestVerifyMissingEvidenceLeavesLevel(t *testing.T) {
	t.Parallel()
	read := verifyRepo(t)
	for _, level := range []string{"implemented", "called", "mentioned"} {
		f := verifyCases[0].f
		f.Evidence = level
		for name, ix := range map[string]*verify.Index{"nil": nil, "empty": verify.NewIndex(nil, verify.Options{})} {
			fs := []finding.Finding{f}
			rep := verify.Upgrade(fs, read, ix)
			if fs[0].Evidence != level || fs[0].Detail != "" || len(rep.Upgraded) != 0 || rep.NoEvidence != 1 {
				t.Errorf("%s index, level %s: %+v %+v", name, level, fs[0], rep)
			}
		}
		// Evidence exists, but for other functions only.
		ix := verifyLoad(t, "valid")
		for _, other := range []finding.Finding{
			verifyFinding("src/sha1.py", "other_function", "SHA-1"),
			verifyFinding("src/sha1.py", "", "SHA-1"),
		} {
			other.Evidence = level
			fs := []finding.Finding{other}
			rep := verify.Upgrade(fs, read, ix)
			if fs[0].Evidence != level || len(rep.Upgraded) != 0 || rep.NoEvidence != 1 || len(rep.Skipped) != 0 {
				t.Errorf("level %s, function %q: %+v %+v", level, other.Function, fs[0], rep)
			}
		}
	}
}

func TestVerifyMatchRefusals(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	read := verifyRepo(t)
	base := verifyCases[0].f
	src, _ := read(base.File)
	mut := func(fn func(*finding.Finding)) finding.Finding { f := base; fn(&f); return f }
	cases := map[string]struct {
		f    finding.Finding
		why  string
		file string
	}{
		"other algorithm": {mut(func(f *finding.Finding) { f.Algorithm = "SHA-256" }), "proves model sha1.compress", ""},
		"substring name":  {mut(func(f *finding.Finding) { f.Algorithm = "SHA-1-HMAC" }), "proves model sha1.compress", ""},
		"no algorithm":    {mut(func(f *finding.Finding) { f.Algorithm = "" }), "only a resolved algorithm finding", ""},
		"ambiguous": {mut(func(f *finding.Finding) {
			f.Status = finding.StatusAmbiguous
			f.Algorithm = ""
			f.Candidates = []finding.Candidate{{Algorithm: "SHA-1"}, {Algorithm: "MD5"}}
		}), "only a resolved algorithm finding", ""},
		"signal":            {mut(func(f *finding.Finding) { f.Flags = []string{"insecure-config"} }), "only a resolved algorithm finding", ""},
		"no function":       {mut(func(f *finding.Finding) { f.Function = "" }), "names no function", ""},
		"other function":    {mut(func(f *finding.Finding) { f.Function = "Compress" }), "no evidence for python function Compress", ""},
		"absolute path":     {mut(func(f *finding.Finding) { f.File = "/src/sha1.py" }), "repo-relative", ""},
		"backslash path":    {mut(func(f *finding.Finding) { f.File = `src\sha1.py` }), "repo-relative", ""},
		"dot-dot path":      {mut(func(f *finding.Finding) { f.File = "../src/sha1.py" }), "clean relative", ""},
		"other file name":   {mut(func(f *finding.Finding) { f.File = "src/other.py" }), "different file", ""},
		"c source":          {mut(func(f *finding.Finding) { f.File = "src/sha1.c" }), "no evidence language", ""},
		"go name, py proof": {mut(func(f *finding.Finding) { f.File = "src/sha1.go" }), "no evidence for go function compress", ""},
	}
	for name, c := range cases {
		v, why := verify.Match(c.f, src, ix, read)
		if v != nil || !strings.Contains(why, c.why) {
			t.Errorf("%s: matched=%v reason=%q (want %q)", name, v != nil, why, c.why)
		}
	}
	// Control: the unmodified finding matches.
	if v, why := verify.Match(base, src, ix, read); v == nil {
		t.Fatalf("control: %s", why)
	}
	// An injected resolver can accept a spelling the default refuses, and can
	// refuse the default's match.
	loose := verify.NewIndex(ix.Evidence(), verify.Options{SameAlgorithm: func(a, b string) bool { return a == "SHA1" && b == "SHA-1" }})
	f := base
	f.Algorithm = "SHA1"
	if v, _ := verify.Match(f, src, loose, read); v == nil {
		t.Error("injected resolver ignored")
	}
	if v, _ := verify.Match(base, src, loose, read); v != nil {
		t.Error("injected resolver did not refuse")
	}
	// Spellings the default accepts: whole-name folding only.
	f.Algorithm = "sha_1"
	if v, _ := verify.Match(f, src, ix, read); v == nil {
		t.Error("sha_1 should fold to SHA-1")
	}
	f.Algorithm = "SHA1"
	if v, _ := verify.Match(f, src, ix, read); v != nil {
		t.Error("SHA1 is an alias, not a fold; the default must not guess")
	}
}

func TestVerifyGoMethodSymbols(t *testing.T) {
	t.Parallel()
	raw := verifyFixture(t, "valid/puresha2-sum256.json")
	src, _ := verifyRepo(t)("pkg/sha256.go")
	for _, sym := range []string{"(*Digest).Sum256", "Digest.Sum256", "(Digest).Sum256"} {
		ev, err := verify.Parse("m.json", verifyMutate(t, raw, func(m map[string]any) { m["target"].(map[string]any)["symbol"] = sym }), verify.Options{})
		if err != nil {
			t.Fatal(err)
		}
		ix := verify.NewIndex([]*verify.Evidence{ev}, verify.Options{})
		for _, fn := range []string{"(*Digest).Sum256", "Digest.Sum256"} {
			if v, why := verify.Match(verifyFinding("pkg/sha256.go", fn, "SHA-256"), src, ix, nil); v == nil {
				t.Errorf("evidence %q, finding %q: %s", sym, fn, why)
			}
		}
		// A bare method name is not the method.
		if v, _ := verify.Match(verifyFinding("pkg/sha256.go", "Sum256", "SHA-256"), src, ix, nil); v != nil {
			t.Errorf("evidence %q matched a bare name", sym)
		}
	}
}

func TestVerifyUpgradeReadsOnlyWhatItNeeds(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	repo := verifyRepo(t)
	reads := map[string]int{}
	read := func(p string) ([]byte, error) { reads[p]++; return repo(p) }
	py := verifyCases[0].f
	py2 := py
	py2.Line = 40
	fs := []finding.Finding{
		py, py2,
		verifyFinding("src/other.py", "unrelated", "AES"),
		verifyFinding("src/app.c", "main", "AES"),
	}
	verify.Upgrade(fs, read, ix)
	if len(reads) != 1 || reads["src/sha1.py"] != 1 {
		t.Errorf("reads = %v", reads)
	}
	if fs[0].Evidence != "verified" || fs[1].Evidence != "verified" || fs[2].Evidence != "implemented" {
		t.Errorf("levels: %s %s %s", fs[0].Evidence, fs[1].Evidence, fs[2].Evidence)
	}
	// An unreadable file leaves the finding alone and is reported.
	gone := func(string) ([]byte, error) { return nil, os.ErrNotExist }
	fs = []finding.Finding{py}
	rep := verify.Upgrade(fs, gone, ix)
	if fs[0].Evidence != "implemented" || len(rep.ReadErrors) != 1 {
		t.Errorf("%+v %+v", fs[0], rep)
	}
}

func TestVerifyNeverTrustsAnExistingVerified(t *testing.T) {
	t.Parallel()
	ix := verifyLoad(t, "valid")
	f := verifyFinding("src/app.py", "enc", "AES")
	f.Evidence = "verified" // claimed by someone, backed by nothing
	fs := []finding.Finding{f}
	rep := verify.Upgrade(fs, verifyRepo(t), ix)
	if len(rep.UnbackedVerified) != 1 || rep.UnbackedVerified[0] != 0 {
		t.Errorf("unbacked verified not reported: %+v", rep)
	}
	if fs[0].Detail != "" {
		t.Error("detail of an unbacked finding was touched")
	}
	rep = verify.Upgrade(fs, verifyRepo(t), nil)
	if len(rep.UnbackedVerified) != 1 {
		t.Errorf("nil index: %+v", rep)
	}
}

func TestVerifyScopeNeverWidened(t *testing.T) {
	t.Parallel()
	// A function-level claim stays function-level in the text shown.
	ix := verifyLoad(t, "valid")
	fs := []finding.Finding{verifyCases[0].f}
	rep := verify.Upgrade(fs, verifyRepo(t), ix)
	if rep.Upgraded[0].Verified.Scope != "SHA-1 compression function" {
		t.Fatalf("scope = %q", rep.Upgraded[0].Verified.Scope)
	}
	if strings.Contains(fs[0].Detail, "SHA-1 hash") || strings.Contains(strings.ToLower(fs[0].Detail), "secure") {
		t.Errorf("detail widens the claim: %q", fs[0].Detail)
	}
	if rep.Upgraded[0].Verified.SpecScope != "compress" || rep.Upgraded[0].Verified.Symbol != "compress" {
		t.Errorf("%+v", rep.Upgraded[0].Verified)
	}
}

func TestVerifyGoBuildContextIsShown(t *testing.T) {
	t.Parallel()
	raw := verifyFixture(t, "valid/puresha2-sum256.json")
	ev, err := verify.Parse("b.json", verifyMutate(t, raw, func(m map[string]any) {
		m["target"].(map[string]any)["tags"] = []any{"purego"}
	}), verify.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ix := verify.NewIndex([]*verify.Evidence{ev}, verify.Options{})
	fs := []finding.Finding{verifyCases[1].f}
	verify.Upgrade(fs, verifyRepo(t), ix)
	if !strings.Contains(fs[0].Detail, "build=tags:purego;windows/amd64 ") {
		t.Errorf("detail = %q", fs[0].Detail)
	}
}

func TestVerifyPartiallyValidDirectoryStillWorks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, n := range []string{"valid/python-sha1-compress.json", "rejected/unknown-schema.json", "rejected/truncated.json", "stale/python-sha1-compress-stale.json"} {
		if err := os.WriteFile(filepath.Join(dir, strings.ReplaceAll(n, "/", "_")), verifyFixture(t, n), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	ix, rej, err := verify.LoadDir(dir)
	if err != nil || ix.Len() != 2 || len(rej) != 2 {
		t.Fatalf("len=%d rejects=%v err=%v", ix.Len(), rej, err)
	}
	fs := []finding.Finding{verifyCases[0].f}
	rep := verify.Upgrade(fs, verifyRepo(t), ix)
	if fs[0].Evidence != "verified" || len(rep.Upgraded) != 1 {
		t.Errorf("%+v", rep)
	}
}
