package core_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/commands"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/signals"
	"encrypinv/internal/core/walk"
)

func signalsLit(lang string, kind observe.Kind, sym, value string) observe.Observation {
	return observe.Observation{Kind: kind, Lang: lang, File: "x/f", Line: 3, Symbol: sym, Value: value, Raw: value}
}

func signalsHits(t *testing.T, obs ...observe.Observation) []signals.Hit {
	t.Helper()
	e, _ := signalsEngine(t)
	return e.MatchFileHits(obs, "", nil)
}

// False-positive guards for the URL signals: only a plain scheme with a real,
// non-reserved host is a candidate.
func TestSignalsURLGuards(t *testing.T) {
	cases := []struct {
		url  string
		code bool // is a candidate as a string in code
		cfg  bool // is a candidate as a configuration value
	}{
		{"http://api.corp.net/v1", false, false},
		{"HTTP://API.CORP.NET/V1", false, false},
		{"http://203.0.114.5/x", false, false},
		{"http://10.0.0.5:8080/x", false, false},
		{"ftp://files.corp.net/x", true, true},
		{"telnet://box.corp.net", true, true},
		{"ldap://dir.corp.net:389", true, true},
		{"http://user:secret@api.corp.net/v1?token=abc", false, false},
		// protected schemes
		{"https://api.corp.net/v1", false, false},
		{"ldaps://dir.corp.net", false, false},
		{"sftp://files.corp.net", false, false},
		{"ssh://box.corp.net", false, false},
		// loopback
		{"http://localhost:8080/x", false, false},
		{"http://LOCALHOST/x", false, false},
		{"http://127.0.0.1/x", false, false},
		{"http://127.1.2.3:9/x", false, false},
		{"http://[::1]:8080/x", false, false},
		{"http://0.0.0.0:8000/", false, false},
		{"http://app.localhost/", false, false},
		// documentation and example hosts
		{"http://example.com/a", false, false},
		{"http://www.example.org/a", false, false},
		{"ftp://files.example.net/a", false, false},
		{"http://service.test/a", false, false},
		{"http://host.example/a", false, false},
		{"http://192.0.2.7/a", false, false},
		{"http://198.51.100.7/a", false, false},
		{"http://203.0.113.7/a", false, false},
		{"http://[2001:db8::1]/a", false, false},
		// reserved invalid names: excluded in code, a candidate in configuration
		// values (the corpus writes its configuration endpoints that way)
		{"http://payments.example.invalid/api", false, false},
		{"http://x.invalid/", false, false},
		// XML namespaces and licence hosts are names, not endpoints
		{"http://www.w3.org/2001/XMLSchema", false, false},
		{"http://schemas.xmlsoap.org/soap/envelope/", false, false},
		{"http://java.sun.com/xml/ns/javaee", false, false},
		{"http://www.apache.org/licenses/LICENSE-2.0", false, false},
		// not one whole URL
		{"http://", false, false},
		{"ftp://", false, false},
		{"http:///path", false, false},
		{"http://%s/path", false, false},
		{"http://${HOST}/path", false, false},
		{"http://{host}:8080/", false, false},
		{"http://<host>/", false, false},
		{"http://host:port/", false, false},
		{"Connecting to http://corp.net/x now", false, false},
		{"see http://corp.net/x", false, false},
		{"http", false, false},
		{"", false, false},
	}
	for _, c := range cases {
		code := signalsHits(t, signalsLit("go", observe.KindLiteral, "", c.url))
		if got := len(code) > 0; got != c.code {
			t.Errorf("code literal %q: candidate=%v, want %v (%v)", c.url, got, c.code, code)
		}
		cfg := signalsHits(t, signalsLit("config", observe.KindConfigKey, "endpoint", c.url))
		if got := len(cfg) > 0; got != c.cfg {
			t.Errorf("config value %q: candidate=%v, want %v (%v)", c.url, got, c.cfg, cfg)
		}
	}
}

// Credentials and query strings in a URL never reach a finding.
func TestSignalsEvidenceRedactsSecrets(t *testing.T) {
	call := observe.Observation{Kind: observe.KindCall, Lang: "go", File: "x/f", Line: 4, Symbol: "net/http.Get",
		Args: []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: "http://user:hunter2@api.corp.net/v1?token=abc123&k=v"}}}
	hits := signalsHits(t, call)
	if len(hits) != 1 {
		t.Fatalf("hits: %v", hits)
	}
	d := hits[0].Finding.Detail
	for _, leak := range []string{"hunter2", "user:", "abc123", "token="} {
		if strings.Contains(d, leak) {
			t.Errorf("detail leaks %q: %s", leak, d)
		}
	}
	if !strings.Contains(d, "http://api.corp.net)") {
		t.Errorf("detail lost the host: %s", d)
	}
	call = observe.Observation{Kind: observe.KindCall, Lang: "go", File: "x/f", Line: 4, Symbol: "net/http.Get",
		Args: []observe.Arg{{Kind: observe.ArgLiteral, LitType: observe.LitString, Value: "http://u:pw@h.corp.net/p?s=1"}}}
	hits = signalsHits(t, call)
	if len(hits) != 1 || strings.Contains(hits[0].Finding.Detail, "pw") || strings.Contains(hits[0].Finding.Detail, "s=1") {
		t.Errorf("call evidence: %v", hits)
	}
}

// Every signal finding is a candidate with evidence and a confidence, in the
// agreed words, and validates under the findings schema.
func TestSignalsFindingsAreCandidates(t *testing.T) {
	e, _ := signalsEngine(t)
	n := 0
	for _, f := range signalsExpect(t) {
		for _, h := range signalsRun(t, e, f) {
			n++
			fd := h.Finding
			if fd.TriageReason == "inventory-only" {
				if fd.Triage != finding.TriageBackground || len(fd.Flags) != 0 || fd.Status != finding.StatusUnknown {
					t.Errorf("%s:%d inventory-only fields: %+v", f.File, fd.Line, fd)
				}
			} else {
				if !fd.IsSignal() {
					t.Errorf("%s:%d not flagged as a signal: %v", f.File, fd.Line, fd.Flags)
				}
				if !strings.HasPrefix(fd.Detail, "possible missing protection") && !strings.HasPrefix(fd.Detail, "possible insecure configuration") {
					t.Errorf("%s:%d wording: %s", f.File, fd.Line, fd.Detail)
				}
				if fd.Status != finding.StatusResolved {
					t.Errorf("%s:%d fields: %+v", f.File, fd.Line, fd)
				}
			}
			if !strings.Contains(fd.Detail, "(evidence: ") {
				t.Errorf("%s:%d carries no evidence: %s", f.File, fd.Line, fd.Detail)
			}
			low := strings.ToLower(fd.Detail)
			for _, bad := range []string{"vulnerable", "is insecure", "is disabled.", "confirmed", "exploit"} {
				if strings.Contains(low, bad) {
					t.Errorf("%s:%d states a fact (%q): %s", f.File, fd.Line, bad, fd.Detail)
				}
			}
			if fd.Confidence == "" || fd.Severity == "" || fd.Evidence == "" || fd.Algorithm != "" {
				t.Errorf("%s:%d fields: %+v", f.File, fd.Line, fd)
			}
			if fd.Evidence == "verified" || fd.Evidence == "implemented" {
				t.Errorf("signal claims evidence %s", fd.Evidence)
			}
			if p := fd.Validate(); len(p) != 0 {
				t.Errorf("%s:%d invalid: %v", f.File, fd.Line, p)
			}
		}
	}
	if n < 60 {
		t.Errorf("only %d signal findings in the fixtures", n)
	}
}

// A signal that defers to the algorithm findings is dropped on a line they
// already report; the others stay.
func TestSignalsDeferToAlgorithmFindings(t *testing.T) {
	e, _ := signalsEngine(t)
	f := signalsExpectFile{File: "go/positive.go"}
	all := signalsRun(t, e, f)
	f.Covered = []int{25, 40, 44}
	some := signalsRun(t, e, f)
	has := func(hs []signals.Hit, line int, sig string) bool {
		for _, h := range hs {
			if h.Finding.Line == line && h.Signal == sig {
				return true
			}
		}
		return false
	}
	if !has(all, 25, "signal-deprecated-tls-version") || !has(all, 40, "signal-weak-randomness") || !has(all, 44, "signal-jwt-alg-none") {
		t.Fatal("deferring signals missing without a covered line")
	}
	for _, c := range [][2]interface{}{{25, "signal-deprecated-tls-version"}, {40, "signal-weak-randomness"}, {44, "signal-jwt-alg-none"}} {
		if has(some, c[0].(int), c[1].(string)) {
			t.Errorf("line %d %s should defer", c[0], c[1])
		}
	}
	if !has(some, 25, "signal-tls-verification-disabled") {
		t.Error("verification-disabled must not defer to an algorithm finding on the same line")
	}
}

// The weak-randomness signal needs a security-looking name.
func TestSignalsWeakRandomnessNeedsAHint(t *testing.T) {
	mk := func(fn string) observe.Observation {
		return observe.Observation{Kind: observe.KindCall, Lang: "python", File: "x/f", Line: 3, Function: fn, Symbol: "random.randint", Raw: "random.randint(0, 9)"}
	}
	for fn, want := range map[string]bool{
		"session_token": true, "makeToken": true, "gen_nonce": true, "new_salt": true, "pickKey": true, "iv_bytes": true,
		"roll_dice": false, "shuffle_cards": false, "monkey": false, "keyboard": false, "": false,
	} {
		if got := len(signalsHits(t, mk(fn))) > 0; got != want {
			t.Errorf("function %q: candidate=%v want %v", fn, got, want)
		}
	}
	obs := mk("")
	obs.Raw = "secret = random.randint(0, 9)"
	if len(signalsHits(t, obs)) != 1 {
		t.Error("a hint in the source text of the call should count")
	}
}

func signalsTree(t *testing.T, files map[string]string) string {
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

const signalsBadGo = `package x

import "crypto/tls"

func c() *tls.Config { return &tls.Config{InsecureSkipVerify: true} }
`

// Test and vendored files are tagged and carried, not hidden; the signals pass
// can be switched off and then changes nothing else.
func TestSignalsRunContextsAndSwitch(t *testing.T) {
	dir := signalsTree(t, map[string]string{
		"app/main.go":        signalsBadGo,
		"app/main_test.go":   signalsBadGo,
		"vendor/lib/lib.go":  signalsBadGo,
		"app/clean.go":       "package x\n\nconst Safe = \"https://api.corp.net\"\n",
		"app/notes.md":       "http://corp.net/docs InsecureSkipVerify: true\n",
		"app/config.yaml":    "endpoint: http://corp.net/x\n",
		"app/commented.go":   "package x\n\n// InsecureSkipVerify: true and http://corp.net/x\n",
		"app/commented_2.py": "# verify=False and http://corp.net/x\n\"\"\"ftp://corp.net/x\"\"\"\n",
	})
	run := func(opts scan.Options) *scan.Result {
		opts.Walk.Git = walk.GitOff
		res, err := scan.Run(context.Background(), dir, knLoad(t), scan.DefaultReaders(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := res.Document.Validate(); err != nil {
			t.Fatal(err)
		}
		return res
	}
	on := run(scan.Options{})
	ctxs := map[string]string{}
	for _, f := range on.Document.Findings {
		if !f.IsSignal() {
			continue
		}
		if f.Rule != "signal-tls-verification-disabled" && f.Rule != "signal-plaintext-http" {
			t.Errorf("unexpected signal %s at %s:%d", f.Rule, f.File, f.Line)
		}
		ctxs[f.File] = f.Context
	}
	want := map[string]string{"app/main.go": "security", "app/main_test.go": "test", "vendor/lib/lib.go": "vendored"}
	if len(ctxs) != len(want) {
		t.Fatalf("signal files: %v", ctxs)
	}
	for f, c := range want {
		if ctxs[f] != c {
			t.Errorf("%s: context %q, want %q", f, ctxs[f], c)
		}
	}
	if on.Stats.Signals != 3 {
		t.Errorf("stats signals = %d", on.Stats.Signals)
	}
	off := run(scan.Options{NoSignals: true})
	if off.Stats.Signals != 0 || off.Stats.Total != on.Stats.Total-3 {
		t.Errorf("no-signals: %+v vs %+v", off.Stats, on.Stats)
	}
	for _, f := range off.Document.Findings {
		if f.IsSignal() {
			t.Errorf("signal with NoSignals: %+v", f)
		}
	}
	// Same result at one and many workers.
	one, many := run(scan.Options{Workers: 1}), run(scan.Options{Workers: 8})
	var a, b bytes.Buffer
	_ = finding.Encode(&a, one.Document)
	_ = finding.Encode(&b, many.Document)
	if a.String() != b.String() {
		t.Error("output depends on the number of workers")
	}
}

// The flag on the command line.
func TestSignalsNoSignalsFlag(t *testing.T) {
	dir := signalsTree(t, map[string]string{"main.go": signalsBadGo})
	run := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		env := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
		code := commands.Run(context.Background(), append([]string{"scan", dir, "--no-git"}, args...), env)
		return code, out.String()
	}
	code, out := run("--format", "json")
	if code != 0 || !strings.Contains(out, "signal-tls-verification-disabled") || !strings.Contains(out, "insecure-config") {
		t.Fatalf("default run: %d %s", code, out)
	}
	code, out = run("--format", "json", "--no-signals")
	if code != 0 || strings.Contains(out, "signal-") || strings.Contains(out, "insecure-config") {
		t.Fatalf("--no-signals run: %d %s", code, out)
	}
	_, text := run()
	if !strings.Contains(text, "signal: possible insecure configuration") {
		t.Errorf("text output does not describe the signal:\n%s", text)
	}
	// An insecure-config signal (verification switched off) fails --fail-on:
	// a gate that passes on disabled TLS verification gates nothing. A
	// missing-crypto signal alone does not, and --no-signals removes both.
	if code, _ := run("--fail-on", "weak"); code != 1 {
		t.Errorf("--fail-on weak with an insecure-config signal: exit %d, want 1", code)
	}
	if code, _ := run("--fail-on", "quantum"); code != 1 {
		t.Errorf("--fail-on quantum with an insecure-config signal: exit %d, want 1", code)
	}
	if code, _ := run("--fail-on", "weak", "--no-signals"); code != 0 {
		t.Errorf("--fail-on weak --no-signals: exit %d, want 0", code)
	}
}

// The engine in code knows no API, protocol or library name: those are data.
func TestSignalsEngineKnowsNoNames(t *testing.T) {
	banned := []string{
		"InsecureSkipVerify", "CERT_NONE", "verify=", "rejectUnauthorized", "TLSv1", "SSLv3", "VersionTLS", "HostnameVerifier",
		"TrustManager", "SigningMethodNone", "math/rand", "java.util", "requests", "jsonwebtoken", "curl_easy", "SSL_VERIFY",
		"http://", "ftp://", "telnet", "ldap", "example.com", "localhost", "127.0.0.1",
	}
	files, err := filepath.Glob(filepath.Join("..", "..", "internal", "core", "signals", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no sources: %v", err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue // documentation may name examples
			}
			for _, w := range banned {
				if strings.Contains(line, w) {
					t.Errorf("%s:%d names %q in code: %s", filepath.Base(f), i+1, w, strings.TrimSpace(line))
				}
			}
		}
	}
}
