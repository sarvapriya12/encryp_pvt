package core_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"encrypinv/data"
	"encrypinv/internal/commands"
	"encrypinv/internal/core/knowledge"
)

func knLocked(t *testing.T) fstest.MapFS {
	t.Helper()
	fsys := knFS(knEnt("A", "hash", ""), "")
	lock, err := knowledge.BuildLock(fsys)
	if err != nil {
		t.Fatal(err)
	}
	fsys[knowledge.LockFile] = &fstest.MapFile{Data: lock.Encode()}
	return fsys
}

func TestLockDetectsTampering(t *testing.T) {
	fsys := knLocked(t)
	if p, err := knowledge.CheckLock(fsys); err != nil || len(p) != 0 {
		t.Fatalf("fresh lock: %v %v", p, err)
	}
	// modified
	mod := knLocked(t)
	mod["entities/test.json"] = &fstest.MapFile{Data: append(append([]byte{}, mod["entities/test.json"].Data...), ' ')}
	if p, _ := knowledge.CheckLock(mod); len(p) != 1 || !strings.Contains(p[0], "modified") {
		t.Errorf("modified file: %v", p)
	}
	// unlocked new file
	add := knLocked(t)
	add["entities/new.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"entities":[]}`)}
	if p, _ := knowledge.CheckLock(add); len(p) != 1 || !strings.Contains(p[0], "not in the lock file") {
		t.Errorf("added file: %v", p)
	}
	// removed file
	rem := knLocked(t)
	rem["policies/gone.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"profiles":[]}`)}
	lock, _ := knowledge.BuildLock(rem)
	rem[knowledge.LockFile] = &fstest.MapFile{Data: lock.Encode()}
	delete(rem, "policies/gone.json")
	if p, _ := knowledge.CheckLock(rem); len(p) != 1 || !strings.Contains(p[0], "missing") {
		t.Errorf("removed file: %v", p)
	}
	// no lock file
	none := knFS(knEnt("A", "hash", ""), "")
	if _, err := knowledge.CheckLock(none); err == nil {
		t.Error("a missing lock file must be an error")
	}
	// damaged lock files
	for name, body := range map[string]string{
		"garbage":       `{`,
		"wrong version": `{"schema_version":9,"algorithm":"sha256","files":{}}`,
		"wrong algo":    `{"schema_version":1,"algorithm":"md5","files":{}}`,
		"unknown field": `{"schema_version":1,"algorithm":"sha256","files":{},"x":1}`,
	} {
		bad := knFS(knEnt("A", "hash", ""), "")
		bad[knowledge.LockFile] = &fstest.MapFile{Data: []byte(body)}
		if _, err := knowledge.CheckLock(bad); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// The lock hashes text with CRLF converted, so a Windows checkout still matches.
func TestLockIgnoresLineEndings(t *testing.T) {
	lf := knLocked(t)
	crlf := knLocked(t)
	crlf["entities/test.json"] = &fstest.MapFile{Data: bytes.ReplaceAll(append(lf["entities/test.json"].Data, '\n'), []byte("\n"), []byte("\r\n"))}
	a, _ := knowledge.BuildLock(fstest.MapFS{"entities/test.json": {Data: append(lf["entities/test.json"].Data, '\n')}})
	b, _ := knowledge.BuildLock(fstest.MapFS{"entities/test.json": {Data: crlf["entities/test.json"].Data}})
	if a.Files["entities/test.json"] != b.Files["entities/test.json"] {
		t.Error("CRLF and LF must hash the same")
	}
}

func TestLockIsDeterministicAndSorted(t *testing.T) {
	a, err := knowledge.BuildLock(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := knowledge.BuildLock(data.Knowledge())
	if !bytes.Equal(a.Encode(), b.Encode()) {
		t.Error("lock output must be deterministic")
	}
	if _, ok := a.Files[knowledge.LockFile]; ok {
		t.Error("the lock file must not list itself")
	}
	if !bytes.HasSuffix(a.Encode(), []byte("}\n")) {
		t.Error("lock file ends with a newline")
	}
}

// The data embedded in the binary must match its lock file. If this fails,
// someone edited a data file without running `encrypp-inv knowledge lock`.
func TestEmbeddedDataMatchesLock(t *testing.T) {
	p, err := knowledge.CheckLock(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != 0 {
		t.Fatalf("data changed without re-locking (run `go run . knowledge lock` after review):\n%s", strings.Join(p, "\n"))
	}
}

func TestCheckReport(t *testing.T) {
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	rep := knowledge.Check(data.Knowledge(), knowledge.CheckOptions{Now: now})
	if !rep.OK() {
		t.Fatalf("embedded data has problems: %v", rep.Problems)
	}
	if rep.Entities < 150 || len(rep.Profiles) != 4 || rep.Rules < 20 || len(rep.Unverified) == 0 || len(rep.Stale) != 0 {
		t.Errorf("report = %+v", rep)
	}
	// Stale entries are warnings by default and problems with FailOnStale.
	late := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	w := knowledge.Check(data.Knowledge(), knowledge.CheckOptions{Now: late})
	if !w.OK() || len(w.Warnings) == 0 {
		t.Errorf("stale should warn: ok=%v warnings=%d", w.OK(), len(w.Warnings))
	}
	f := knowledge.Check(data.Knowledge(), knowledge.CheckOptions{Now: late, FailOnStale: true})
	if f.OK() {
		t.Error("FailOnStale must fail when entries are stale")
	}
	// Bad data and a missing lock are problems, never a panic.
	bad := knowledge.Check(fstest.MapFS{"entities/a.json": {Data: []byte(`{"schema_version":1,"entities":[{"id":"A"}]}`)}}, knowledge.CheckOptions{Now: now})
	if bad.OK() || len(bad.Problems) < 2 {
		t.Errorf("bad data report = %+v", bad)
	}
	// A quantum status is required where it applies.
	noq := knowledge.Check(fstest.MapFS{"entities/a.json": {Data: []byte(`{"schema_version":1,"entities":[{"id":"A","type":"hash","sources":[` + knSrc + `],"review_by":"2027-01-01"}]}`)}}, knowledge.CheckOptions{Now: now})
	found := false
	for _, p := range noq.Problems {
		if strings.Contains(p, "needs a quantum status") {
			found = true
		}
	}
	if !found {
		t.Errorf("missing quantum status not reported: %v", noq.Problems)
	}
}

// --- command level -------------------------------------------------------

func knRun(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	code := commands.Run(context.Background(), args, env)
	return code, out.String(), errb.String()
}

// knCopyData copies the shipped data directory (including LOCK.json) to a temp dir.
func knCopyData(t *testing.T) string {
	t.Helper()
	src := filepath.Join("..", "..", "data", "knowledge")
	dir := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dst, raw, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestCommandCheckPassesOnShippedData(t *testing.T) {
	code, out, errs := knRun(t, "knowledge", "check")
	if code != commands.ExitOK || !strings.Contains(out, "ok") {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	code, out, _ = knRun(t, "knowledge", "check", "--json")
	if code != commands.ExitOK || !strings.Contains(out, `"problems": null`) && !strings.Contains(out, `"problems": []`) {
		t.Fatalf("json: exit %d\n%s", code, out)
	}
	if code, _, _ := knRun(t, "knowledge", "check", "--dir", knCopyData(t)); code != commands.ExitOK {
		t.Errorf("copy of the data must check clean, exit %d", code)
	}
}

// An edit without re-locking fails the check; locking fixes it.
func TestCommandCheckFailsWhenEditedWithoutLocking(t *testing.T) {
	dir := knCopyData(t)
	target := filepath.Join(dir, "entities", "hash.json")
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	// A harmless-looking edit: change a note.
	edited := strings.Replace(string(raw), "Not Keccak-256", "Not Keccak 256", 1)
	if edited == string(raw) {
		t.Fatal("test edit did not apply")
	}
	if err := os.WriteFile(target, []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, _ := knRun(t, "knowledge", "check", "--dir", dir)
	if code != commands.ExitFindings || !strings.Contains(out, "modified since it was locked") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, out, errs := knRun(t, "knowledge", "lock", "--dir", dir); code != commands.ExitOK || !strings.Contains(out, "locked") {
		t.Fatalf("lock: exit %d %s %s", code, out, errs)
	}
	if code, out, _ := knRun(t, "knowledge", "check", "--dir", dir); code != commands.ExitOK {
		t.Fatalf("after locking: exit %d\n%s", code, out)
	}
}

func TestCommandLockRefusesInvalidData(t *testing.T) {
	dir := knCopyData(t)
	target := filepath.Join(dir, "entities", "hash.json")
	if err := os.WriteFile(target, []byte(`{"schema_version":1,"entities":[{"id":"X"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, knowledge.LockFile))
	code, _, errs := knRun(t, "knowledge", "lock", "--dir", dir)
	if code != commands.ExitRuntime || !strings.Contains(errs, "refusing to lock") {
		t.Fatalf("exit %d %s", code, errs)
	}
	after, _ := os.ReadFile(filepath.Join(dir, knowledge.LockFile))
	if !bytes.Equal(before, after) {
		t.Error("the lock file must not change when the data is invalid")
	}
	if code, _, _ := knRun(t, "knowledge", "lock", "--dir", filepath.Join(dir, "nope")); code != commands.ExitUsage {
		t.Errorf("missing directory: exit %d", code)
	}
	if code, _, _ := knRun(t, "knowledge", "check", "--dir", t.TempDir()); code != commands.ExitFindings {
		t.Errorf("empty directory must fail the check, exit %d", code)
	}
}

func TestCommandShowAndResolve(t *testing.T) {
	code, out, _ := knRun(t, "knowledge", "show", "RSA")
	if code != commands.ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"replace as key-agree", "ML-KEM-768", "replace as sign", "ML-DSA-65", "shor-vulnerable", "deprecated from 2031-01-01"} {
		if !strings.Contains(out, want) {
			t.Errorf("show RSA lacks %q:\n%s", want, out)
		}
	}
	code, out, _ = knRun(t, "knowledge", "show", "SHA256withRSA")
	if code != commands.ExitOK || !strings.Contains(out, "made of:    SHA-256 (as hash)") || !strings.Contains(out, "made of:    RSA (as sign)") {
		t.Errorf("composite parts missing:\n%s", out)
	}
	code, out, _ = knRun(t, "knowledge", "show", "Ed25519")
	if !strings.Contains(out, "inherited from EdDSA") {
		t.Errorf("inherited replacement not shown:\n%s", out)
	}
	if code, out, _ := knRun(t, "knowledge", "show", "BLAKE3"); code != commands.ExitOK || !strings.Contains(out, "VERIFY") {
		t.Errorf("unverified entity must be marked:\n%s", out)
	}
	if code, _, _ := knRun(t, "knowledge", "show", "sha-2256"); code != commands.ExitFindings {
		t.Errorf("unknown name: exit %d", code)
	}
	if code, _, _ := knRun(t, "knowledge", "show", "RSA", "--profile", "nope"); code != commands.ExitUsage {
		t.Errorf("unknown profile: exit %d", code)
	}
	if code, out, _ := knRun(t, "knowledge", "show", "MD5", "--include-unverified"); code != commands.ExitOK || !strings.Contains(out, "[unverified]") {
		t.Errorf("--include-unverified:\n%s", out)
	}
	if code, out, _ := knRun(t, "knowledge", "show", "MD5"); code != commands.ExitOK || strings.Contains(out, "[unverified]") {
		t.Errorf("unverified rules are hidden by default:\n%s", out)
	}
	if code, out, _ := knRun(t, "knowledge", "resolve", "none", "--in", "jose"); code != commands.ExitOK || !strings.Contains(out, "JWS-none") {
		t.Errorf("resolve --in jose: %d %s", code, out)
	}
	if code, _, _ := knRun(t, "knowledge", "resolve", "none"); code != commands.ExitFindings {
		t.Errorf("bare none must not resolve, exit %d", code)
	}
	if code, out, _ := knRun(t, "knowledge", "show", "AES-256", "--json"); code != commands.ExitOK || !strings.Contains(out, `"effective_quantum": "grover-reduced"`) {
		t.Errorf("json show: %d %s", code, out)
	}
	if code, _, _ := knRun(t, "knowledge", "check", "extra"); code != commands.ExitUsage {
		t.Errorf("check takes no arguments, exit %d", code)
	}
}
