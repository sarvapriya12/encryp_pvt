package core_test

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"encrypinv/internal/commands"
	"encrypinv/internal/core/config"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

const encconfigValid = `# declarations
version: 1
policy: nist
ignore:
  - docs/**
  - "**/*.generated.py"
wrappers:
  - call: acme.digest
    language: python
    sink: hashlib.new
    args: [0, 1]
bindings:
  - id: acme-seal
    language: python
    symbol: acme.crypto.seal
    library: acme
    role: encrypt
    entity: AES-256
  - id: acme-named
    language: python
    symbol: acme.crypto.named
    role: hash
    entity_from:
      arg: 0
      parse: name
    params:
      - arg: 1
        as: key-bits
`

func encconfigParse(t *testing.T, text string) *config.Config {
	t.Helper()
	cfg, err := config.Parse(".encryp.yml", []byte(text))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if err := cfg.Validate(resolveKB(t)); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return cfg
}

func TestEncconfigValid(t *testing.T) {
	t.Parallel()
	cfg := encconfigParse(t, encconfigValid)
	if cfg.Version != 1 || cfg.Policy != "nist" || !reflect.DeepEqual(cfg.Ignore, []string{"docs/**", "**/*.generated.py"}) {
		t.Errorf("top level: %+v", cfg)
	}
	if len(cfg.Wrappers) != 1 || cfg.Wrappers[0].Call != "acme.digest" || !reflect.DeepEqual(cfg.Wrappers[0].Args, []int{0, 1}) {
		t.Errorf("wrappers: %+v", cfg.Wrappers)
	}
	kbs := cfg.KnowledgeBindings()
	if len(kbs) != 2 || kbs[0].ID != "user.acme-seal" || kbs[0].Library != "acme" || kbs[1].Library != "acme" {
		t.Errorf("bindings: %+v", kbs)
	}
	if dw := cfg.DeclaredWrappers(); len(dw) != 1 || dw[0].Source != ".encryp.yml:8" {
		t.Errorf("declared wrappers: %+v", dw)
	}
	// the empty file and a comment-only file are valid and declare nothing
	for _, s := range []string{"", "# nothing\n", "version: 1\n"} {
		if cfg := encconfigParse(t, s); len(cfg.Wrappers)+len(cfg.Bindings)+len(cfg.Ignore) != 0 {
			t.Errorf("%q declared something: %+v", s, cfg)
		}
	}
}

func TestEncconfigErrorsCarryLineNumbers(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		text string
		line int
		msg  string
	}{
		{"unknown top key", "version: 1\nplicy: nist\n", 2, "plicy"},
		{"tab", "ignore:\n\t- a\n", 2, "tab"},
		{"duplicate key", "policy: nist\npolicy: nist\n", 2, "duplicate key"},
		{"second document", "policy: nist\n---\npolicy: x\n", 2, "second YAML document"},
		{"anchor", "policy: &a nist\n", 1, "anchors"},
		{"tag", "policy: !!str nist\n", 1, "tags"},
		{"block scalar", "policy: |\n  nist\n", 1, "block scalars"},
		{"flow map", "policy: {a: b}\n", 1, "flow mappings"},
		{"unterminated flow seq", "ignore: [a, b\n", 1, "flow sequence"},
		{"bad version", "version: 2\n", 1, "unsupported version"},
		{"version type", "version: one\n", 1, "version"},
		{"wrappers not a list", "wrappers: x\n", 1, "must be a list"},
		{"wrapper missing key", "wrappers:\n  - call: a.b\n    language: python\n    args: [0]\n", 2, "sink"},
		{"wrapper unknown key", "wrappers:\n  - call: a\n    language: python\n    sink: s\n    args: [0]\n    extra: 1\n", 6, "extra"},
		{"wrapper args negative", "wrappers:\n  - call: a\n    language: python\n    sink: s\n    args: [-2]\n", 5, "-1"},
		{"binding both entities", "bindings:\n  - id: x\n    language: python\n    symbol: a.b\n    role: hash\n    entity: AES\n    entity_from:\n      arg: 0\n", 2, "not both"},
		{"binding no entity", "bindings:\n  - id: x\n    language: python\n    symbol: a.b\n    role: hash\n", 2, "needs entity"},
		{"bad indentation", "ignore:\n  - a\n   - b\n", 3, "indentation"},
		{"not a mapping", "- a\n- b\n", 1, "mapping"},
		{"empty ignore pattern", "ignore:\n  - \"\"\n", 2, "pattern"},
	}
	for _, tt := range tests {
		_, err := config.Parse(".encryp.yml", []byte(tt.text))
		var ce *config.Error
		if !errors.As(err, &ce) || len(ce.Problems) == 0 {
			t.Errorf("%s: want a *config.Error, got %v", tt.name, err)
			continue
		}
		found := false
		for _, p := range ce.Problems {
			if p.Line == tt.line && strings.Contains(p.Msg, tt.msg) && p.File == ".encryp.yml" {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: want a problem at line %d containing %q, got:\n%s", tt.name, tt.line, tt.msg, err)
		}
	}
}

func TestEncconfigValidateAgainstTheKnowledgeBase(t *testing.T) {
	t.Parallel()
	kb := resolveKB(t)
	tests := []struct{ name, text, msg string }{
		{"unknown policy", "policy: nope\n", "unknown policy"},
		{"unknown language", "wrappers:\n  - call: a\n    language: cobol\n    sink: s\n    args: [0]\n", "unknown language"},
		{"sink not bound", "wrappers:\n  - call: a\n    language: python\n    sink: not.bound\n    args: [0]\n", "not a symbol the knowledge base binds"},
		{"unknown entity", "bindings:\n  - id: x\n    language: python\n    symbol: a.b\n    role: hash\n    entity: NOT-AN-ENTITY\n", "unknown entity"},
		{"unknown role", "bindings:\n  - id: x\n    language: python\n    symbol: a.b\n    role: sing\n    entity: AES\n", "unknown role"},
		{"rebinding a known symbol", "bindings:\n  - id: x\n    language: python\n    symbol: hashlib.new\n    role: hash\n    entity: AES\n", "already binds"},
		{"duplicate id", "bindings:\n  - id: x\n    language: python\n    symbol: a.b\n    role: hash\n    entity: AES\n  - id: x\n    language: python\n    symbol: a.c\n    role: hash\n    entity: AES\n", "already used at line 2"},
		{"bad param kind", "bindings:\n  - id: x\n    language: python\n    symbol: a.b\n    role: hash\n    entity_from:\n      arg: 0\n    params:\n      - arg: 1\n        as: bogus\n", "unknown param kind"},
	}
	for _, tt := range tests {
		cfg, err := config.Parse(".encryp.yml", []byte(tt.text))
		if err != nil {
			t.Errorf("%s: Parse: %v", tt.name, err)
			continue
		}
		err = cfg.Validate(kb)
		if err == nil || !strings.Contains(err.Error(), tt.msg) || !strings.Contains(err.Error(), ".encryp.yml:") {
			t.Errorf("%s: Validate = %v, want it to mention %q with a line", tt.name, err, tt.msg)
		}
	}
}

func TestEncconfigLoadAndFind(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{config.FileName: encconfigValid})
	p, ok := config.Find(dir)
	if !ok || filepath.Base(p) != config.FileName {
		t.Fatalf("Find = %q, %v", p, ok)
	}
	if _, err := config.Load(p, resolveKB(t)); err != nil {
		t.Errorf("Load: %v", err)
	}
	if _, ok := config.Find(t.TempDir()); ok {
		t.Error("Find on an empty directory found a file")
	}
	if _, err := config.Load(filepath.Join(dir, "missing.yml"), nil); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Load of a missing file: %v", err)
	}
}

func TestEncconfigMalformedFileIsAUsageError(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"a.py":          "x = 1\n",
		config.FileName: "version: 1\nplicy: nist\nignore: [a\n",
	})
	r := suppressRun(t, dir)
	if r.code != commands.ExitUsage {
		t.Fatalf("exit %d, want 2\nstderr: %s", r.code, r.err)
	}
	for _, want := range []string{".encryp.yml:3"} {
		if !strings.Contains(r.err, want) {
			t.Errorf("stderr should contain %q (with its line):\n%s", want, r.err)
		}
	}
	if r.stdout != "" {
		t.Errorf("stdout must stay empty on a usage error: %q", r.stdout)
	}
	// an explicit --config path is held to the same standard, and --no-config skips the file
	if r := suppressRun(t, dir, "--no-config"); r.code != 0 {
		t.Errorf("--no-config: exit %d: %s", r.code, r.err)
	}
	if r := suppressRun(t, dir, "--config", filepath.Join(dir, "missing.yml")); r.code != commands.ExitUsage {
		t.Errorf("missing --config file: exit %d, want 2", r.code)
	}
}

func TestEncconfigIgnorePathsAreSkippedAndCounted(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"keep/a.py":      "import hashlib\n\n\ndef a(d):\n    return hashlib.md5(d)\n",
		"docs/b.py":      "import hashlib\n\n\ndef b(d):\n    return hashlib.md5(d)\n",
		"x.generated.py": "import hashlib\n\n\ndef c(d):\n    return hashlib.md5(d)\n",
		config.FileName:  "ignore:\n  - docs/**\n  - \"**/*.generated.py\"\n",
	})
	fs, _ := suppressFindings(t, dir)
	if len(fs) != 1 || fs[0].File != "keep/a.py" {
		t.Errorf("findings: %+v", fs)
	}
}

func TestEncconfigDeclaredWrapperEndToEnd(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"app.py":        "import acme\n\n\ndef f():\n    return acme.digest(\"md5\")\n\n\ndef g(x):\n    return acme.digest(x)\n",
		config.FileName: "wrappers:\n  - call: acme.digest\n    language: python\n    sink: hashlib.new\n    args: [0]\n",
	})
	fs, _ := suppressFindings(t, dir)
	f, ok := suppressByLine(fs, "app.py", 5)
	if !ok || f.Status != "resolved" || f.Algorithm != "MD5" || !strings.Contains(f.Detail, ".encryp.yml:2") {
		t.Errorf("declared wrapper not applied (want MD5 with the declaring line in the detail): %+v", f)
	}
	if g, ok := suppressByLine(fs, "app.py", 9); !ok || g.Status != "unknown" {
		t.Errorf("a variable argument stays unknown: %+v", g)
	}
	// without the file nothing is nominated
	dir2 := resolveTree(t, map[string]string{"app.py": "import acme\n\n\ndef f():\n    return acme.digest(\"md5\")\n"})
	// The name layer may still mention the literal; nothing is nominated as a call.
	for _, f := range func() []finding.Finding { fs, _ := suppressFindings(t, dir2); return fs }() {
		if f.Evidence != "mentioned" {
			t.Errorf("an undeclared wrapper produced a non-mention finding: %+v", f)
		}
	}
}

func TestEncconfigDeclaredBindingEndToEnd(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"app.py": "import acme.crypto\n\n\ndef f(k):\n    return acme.crypto.seal(k)\n\n\ndef g(k):\n    return acme.crypto.named(\"sha1\", 256)\n",
		config.FileName: "bindings:\n  - id: acme-seal\n    language: python\n    symbol: acme.crypto.seal\n    role: encrypt\n    entity: AES-256\n" +
			"  - id: acme-named\n    language: python\n    symbol: acme.crypto.named\n    role: hash\n    entity_from:\n      arg: 0\n      parse: name\n",
	})
	fs, _ := suppressFindings(t, dir)
	f, ok := suppressByLine(fs, "app.py", 5)
	if !ok || f.Rule != "user.acme-seal" || f.Status != "resolved" {
		t.Errorf("declared binding: %+v", f)
	}
	if g, ok := suppressByLine(fs, "app.py", 9); !ok || g.Rule != "user.acme-named" || g.Algorithm != "SHA-1" {
		t.Errorf("declared entity_from binding: %+v", g)
	}
}

func TestEncconfigPolicyIsReported(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"a.py":          "x = 1\n",
		config.FileName: "policy: nist\n",
	})
	if r := suppressRun(t, dir, "--format", "json", "--no-signals", "--stats"); r.code != 0 || !strings.Contains(r.err, "nist") {
		t.Errorf("policy from the config file should show in --stats (exit %d):\n%s", r.code, r.err)
	}
	_ = scan.Options{}
}

func FuzzEncconfigParse(f *testing.F) {
	for _, s := range []string{encconfigValid, "", "a: b", "- x", "k: [1, 2", "k:\n\t- x", "---\n---", "k: &a v", "k: \"\\q\"", "wrappers:\n  - call: a\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		cfg, err := config.Parse("f.yml", []byte(s))
		if err != nil {
			var ce *config.Error
			if !errors.As(err, &ce) || len(ce.Problems) == 0 {
				t.Fatalf("error of unexpected type: %T %v", err, err)
			}
			for _, p := range ce.Problems {
				if p.Line < 0 || p.Msg == "" {
					t.Fatalf("bad problem %+v", p)
				}
			}
			return
		}
		if cfg == nil {
			t.Fatal("nil config without error")
		}
	})
}
