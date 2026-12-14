package core_test

import (
	"context"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/score"
	"encrypinv/internal/core/walk"
)

// signalsFS builds a knowledge FS with the given host-class and signal JSON.
func signalsFS(hosts, sigs string) fstest.MapFS {
	fsys := knFS(knEnt("A", "hash", ""), "")
	if hosts != "" {
		hosts = `"host_classes":[` + hosts + `],`
	}
	fsys["signals.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,` + hosts + `"signals":[` + sigs + `]}`)}
	return fsys
}

const signalsHostJSON = `{"id":"loop","description":"d","names":["localhost"],"cidrs":["127.0.0.0/8"],"sources":[` + knSrc + `],"review_by":"2027-01-01"}`

func signalsSigJSON(pattern string) string {
	return `{"id":"s1","title":"t","description":"d","kind":"plaintext-transport","candidate":true,"languages":["go"],
	"flags":["missing-crypto"],"severity":"low","confidence":"low","message":"possible missing protection: x",
	"sources":[` + knSrc + `],"review_by":"2027-01-01","patterns":[` + pattern + `]}`
}

const signalsGoodPattern = `{"id":"p","languages":["go"],"on":["literal"],"value":{"url_schemes":["http"]},"exclude_hosts":["loop"]}`

func TestSignalsDataValidation(t *testing.T) {
	good := signalsFS(signalsHostJSON, signalsSigJSON(signalsGoodPattern))
	kb, err := knowledge.Load(good)
	if err != nil {
		t.Fatalf("good data: %v", err)
	}
	s := kb.Signals()[0]
	if len(s.Patterns) != 1 || len(s.Patterns[0].HostSets) != 1 || s.Patterns[0].HostSets[0].ID != "loop" {
		t.Errorf("host class not resolved into the pattern: %+v", s.Patterns)
	}
	sig := signalsSigJSON(signalsGoodPattern)
	r := func(old, new string) string { return strings.Replace(sig, old, new, 1) }
	bad := map[string]string{
		"no message":       r(`"message":"possible missing protection: x"`, `"message":""`),
		"fact wording":     r(`possible missing protection: x`, `TLS is disabled`),
		"no main flag":     r(`"flags":["missing-crypto"]`, `"flags":["weak"]`),
		"unknown flag":     r(`"flags":["missing-crypto"]`, `"flags":["missing-crypto","vibes"]`),
		"bad severity":     r(`"severity":"low"`, `"severity":"urgent"`),
		"bad confidence":   r(`"confidence":"low"`, `"confidence":"certain"`),
		"pattern no id":    r(`{"id":"p",`, `{`),
		"pattern no lang":  r(`"languages":["go"],"on"`, `"languages":[],"on"`),
		"pattern bad lang": r(`"languages":["go"],"on"`, `"languages":["cobol"],"on"`),
		"pattern no on":    r(`"on":["literal"]`, `"on":[]`),
		"pattern bad on":   r(`"on":["literal"]`, `"on":["vibes"]`),
		"unknown host":     r(`"exclude_hosts":["loop"]`, `"exclude_hosts":["nope"]`),
		"bad regex":        r(`"value":{"url_schemes":["http"]}`, `"value":{"regex":"("}`),
		"bad scheme":       r(`["http"]`, `["HTTP://"]`),
		"empty test":       r(`"value":{"url_schemes":["http"]}`, `"value":{}`),
		"literal no value": r(`"value":{"url_schemes":["http"]},`, ``),
		"matches all":      `{"id":"s1","title":"t","description":"d","kind":"other","candidate":true,"flags":["missing-crypto"],"severity":"low","confidence":"low","message":"possible missing protection: x","sources":[` + knSrc + `],"review_by":"2027-01-01","patterns":[{"id":"p","languages":["go"],"on":["call"]}]}`,
		"args on literal":  r(`"value":{"url_schemes":["http"]}`, `"value":{"equals":["x"]},"args":[{"equals":["y"]}]`),
		"value on call":    r(`"on":["literal"]`, `"on":["call"]`),
		"arg name+index":   `{"id":"s1","title":"t","description":"d","kind":"other","candidate":true,"flags":["missing-crypto"],"severity":"low","confidence":"low","message":"possible missing protection: x","sources":[` + knSrc + `],"review_by":"2027-01-01","patterns":[{"id":"p","languages":["go"],"on":["call"],"args":[{"name":"a","index":1,"equals":["x"]}]}]}`,
		"dup pattern id":   r(signalsGoodPattern, signalsGoodPattern+","+signalsGoodPattern),
		"bad evidence":     r(`"exclude_hosts"`, `"evidence":"verified","exclude_hosts"`),
		"unknown field":    r(`"on":["literal"]`, `"on":["literal"],"vibes":true`),
	}
	for name, s := range bad {
		if _, err := knowledge.Load(signalsFS(signalsHostJSON, s)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	badHost := map[string]string{
		"no id":        `{"description":"d","names":["a"],"sources":[` + knSrc + `],"review_by":"2027-01-01"}`,
		"empty":        `{"id":"h","description":"d","sources":[` + knSrc + `],"review_by":"2027-01-01"}`,
		"bad cidr":     `{"id":"h","description":"d","cidrs":["300.0.0.0/8"],"sources":[` + knSrc + `],"review_by":"2027-01-01"}`,
		"upper name":   `{"id":"h","description":"d","names":["Example.COM"],"sources":[` + knSrc + `],"review_by":"2027-01-01"}`,
		"no source":    `{"id":"h","description":"d","names":["a"],"sources":[],"review_by":"2027-01-01"}`,
		"no review_by": `{"id":"h","description":"d","names":["a"],"sources":[` + knSrc + `]}`,
	}
	for name, h := range badHost {
		if _, err := knowledge.Load(signalsFS(h, signalsSigJSON(signalsGoodPattern))); err == nil {
			t.Errorf("host class %s: expected an error", name)
		}
	}
}

// Old signal data (no matching fields) still loads, and an empty file does too.
func TestSignalsDataBackwardCompatible(t *testing.T) {
	old := `{"id":"s1","title":"t","description":"d","kind":"plaintext-transport","candidate":true,"languages":["go"],"sources":[` + knSrc + `],"review_by":"2027-01-01"}`
	kb, err := knowledge.Load(signalsFS("", old))
	if err != nil || len(kb.Signals()) != 1 {
		t.Fatalf("%v", err)
	}
	if _, err := knowledge.Load(signalsFS("", "")); err != nil {
		t.Fatal(err)
	}
}

// The shipped data: wording, sources, host classes and the rule inventory.
func TestSignalsShippedData(t *testing.T) {
	kb := knLoad(t)
	want := []string{
		"hard-coded-key", "hard-coded-password", "hostname-check-bypass", "predictable-seed",
		"signal-cleartext-listener-config", "signal-deprecated-tls-version", "signal-jwt-alg-none", "signal-jwt-signature-check-disabled", "signal-plaintext-ftp",
		"signal-plaintext-http", "signal-plaintext-ldap", "signal-plaintext-telnet", "signal-ssh-host-key-verification-disabled", "signal-tls-verification-disabled",
		"signal-weak-randomness", "ssh-setting-runtime-controlled", "static-iv", "static-salt", "tls-setting-runtime-controlled", "tls-transport-default-off", "tls-verification-default-off", "trust-all-certificates",
	}
	var got []string
	langs := map[string]bool{}
	for _, s := range kb.Signals() {
		got = append(got, s.ID)
		if !s.Candidate || len(s.Sources) == 0 || len(s.Patterns) == 0 {
			t.Errorf("%s: candidate/sources/patterns missing", s.ID)
		}
		if s.InventoryOnly {
			if s.Message == "" {
				t.Errorf("%s: empty message", s.ID)
			}
		} else if !strings.HasPrefix(s.Message, "possible missing protection") && !strings.HasPrefix(s.Message, "possible insecure configuration") {
			t.Errorf("%s: message %q", s.ID, s.Message)
		}
		for _, p := range s.Patterns {
			for _, l := range p.Languages {
				langs[l] = true
			}
		}
	}
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("signals %v, want %v", got, want)
	}
	for _, l := range []string{"go", "python", "java", "c", "cpp", "javascript", "typescript", "rust", "csharp", "config"} {
		if !langs[l] {
			t.Errorf("no pattern for language %s", l)
		}
	}
}

// Both modes of the corpus: the signals the three readers can reach. Skipped
// when the corpus is not on this machine.
func TestSignalsCorpusGoPythonJava(t *testing.T) {
	tr := scoreRealCorpus(t)
	dir := scoreCorpusDir()
	var all []finding.Finding
	for _, lang := range []string{"go", "python", "java"} {
		opts := scan.Options{PathPrefix: lang}
		opts.Walk.Git = walk.GitOff
		res, err := scan.Run(context.Background(), filepath.Join(dir, lang), knLoad(t), scan.DefaultReaders(), opts)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, res.Document.Findings...)
	}
	var sig []string
	for _, f := range all {
		if f.IsSignal() {
			sig = append(sig, f.File+":"+strconv.Itoa(f.Line)+" "+f.Rule)
		}
	}
	sort.Strings(sig)
	want := []string{
		"go/app/crypto.go:65 signal-tls-verification-disabled",
		"java/src/main/java/fx/Signals.java:15 signal-tls-verification-disabled",
		"python/app/signals.py:8 signal-tls-verification-disabled",
	}
	if strings.Join(sig, "\n") != strings.Join(want, "\n") {
		t.Errorf("signal findings on go/python/java:\n  %s\nwant:\n  %s", strings.Join(sig, "\n  "), strings.Join(want, "\n  "))
	}
	// Strict scoring, signal and tls categories (the rows the three readers can
	// reach): the three signal labels and the three TLS labels are found, the
	// TLS label that shares line 65 with a signal included, and the signals add
	// no false positive.
	rep := scoreMust(t, tr, &finding.Document{Schema: finding.SchemaVersion, Findings: all}, score.Options{})
	seen := 0
	for _, g := range rep.ByCategory {
		switch g.Name {
		case "signal", "tls":
			seen++
			if g.TP != 3 || g.FP != 0 {
				t.Errorf("category %s: TP %d FP %d, want TP 3 FP 0", g.Name, g.TP, g.FP)
			}
		}
	}
	if seen != 2 {
		t.Errorf("categories signal and tls not both reported (%d)", seen)
	}
}
