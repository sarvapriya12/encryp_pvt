package commands_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"encrypinv/internal/commands"
)

func runUnresolved(t *testing.T, args ...string) result {
	t.Helper()
	return run(t, append([]string{"unresolved"}, args...)...)
}

func TestUnresolvedScanWithoutNames(t *testing.T) {
	dir := scanCmdDir(t, map[string]string{
		"a.py": "import hashlib\nhashlib.new(\"CUSTOM_HASH_X1\")\n",
	})

	text := runUnresolved(t, "--scan", dir)
	if text.code != commands.ExitOK || text.err != "" {
		t.Fatalf("text: %+v", text)
	}
	if !strings.Contains(text.stdout, "python-hashlib-new") || strings.Contains(text.stdout, "CUSTOM_HASH_X1") {
		t.Fatalf("unexpected text output without --names: %q", text.stdout)
	}

	got := runUnresolved(t, "--scan", dir, "--format", "json")
	if got.code != commands.ExitOK || got.err != "" {
		t.Fatalf("json: %+v", got)
	}
	var doc struct {
		Groups []struct {
			Rule   string `json:"rule"`
			Reason string `json:"reason"`
			Count  int    `json:"count"`
			First  string `json:"first"`
		} `json:"groups"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &doc); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, got.stdout)
	}
	if len(doc.Groups) != 1 || doc.Groups[0].Rule != "python-hashlib-new" || doc.Groups[0].Count != 1 || doc.Groups[0].First != "a.py:2" {
		t.Fatalf("unexpected json groups: %+v", doc.Groups)
	}
	if strings.Contains(got.stdout, "CUSTOM_HASH_X1") {
		t.Fatalf("raw name leaked without --names: %s", got.stdout)
	}
}

func TestUnresolvedScanWithNames(t *testing.T) {
	dir := scanCmdDir(t, map[string]string{
		"b.py": "import hashlib\nhashlib.new(\"ZETA_HASH\")\nhashlib.new(\"ALPHA_HASH\")\n",
		"a.py": "import hashlib\nhashlib.new(\"ALPHA_HASH\")\nhashlib.new(\"BETA_HASH\")\n",
	})

	text := runUnresolved(t, "--scan", dir, "--names")
	if text.code != commands.ExitOK {
		t.Fatalf("text exit %d: %s", text.code, text.err)
	}
	if !strings.Contains(text.err, "scanned source") || !strings.Contains(text.err, "should not be shared") || strings.Count(strings.TrimSpace(text.err), "\n") != 0 {
		t.Fatalf("expected one-line privacy notice on stderr, got %q", text.err)
	}
	wantText := "2\ta.py:2\tALPHA_HASH\n1\ta.py:3\tBETA_HASH\n1\tb.py:2\tZETA_HASH\n"
	if text.stdout != wantText {
		t.Fatalf("got text:\n%q\nwant:\n%q", text.stdout, wantText)
	}

	got := runUnresolved(t, "--scan", dir, "--names", "--format", "json")
	if got.code != commands.ExitOK {
		t.Fatalf("json exit %d: %s", got.code, got.err)
	}
	var doc struct {
		Groups []struct {
			Name  string `json:"name"`
			Count int    `json:"count"`
			First string `json:"first"`
		} `json:"groups"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &doc); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, got.stdout)
	}
	if len(doc.Groups) != 3 {
		t.Fatalf("got %d groups, want 3: %+v", len(doc.Groups), doc.Groups)
	}
	if doc.Groups[0].Name != "ALPHA_HASH" || doc.Groups[0].Count != 2 || doc.Groups[0].First != "a.py:2" ||
		doc.Groups[1].Name != "BETA_HASH" || doc.Groups[1].Count != 1 || doc.Groups[1].First != "a.py:3" ||
		doc.Groups[2].Name != "ZETA_HASH" || doc.Groups[2].Count != 1 || doc.Groups[2].First != "b.py:2" {
		t.Fatalf("unexpected ordering/groups: %+v", doc.Groups)
	}
}

func TestUnresolvedNamesUsageAndExitCodes(t *testing.T) {
	dir := scanCmdDir(t, map[string]string{"a.py": "import hashlib\nhashlib.new(\"CUSTOM_A\")\n"})
	filePath := filepath.Join(dir, "a.py")
	scanJSON := filepath.Join(t.TempDir(), "scan.json")
	if err := os.WriteFile(scanJSON, []byte(`{"schema":"encryp-inv/findings/v1","findings":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		args []string
		want int
	}{
		{"names without scan", []string{"--names", scanJSON}, commands.ExitUsage},
		{"scan and positional file", []string{"--scan", dir, scanJSON}, commands.ExitUsage},
		{"missing scan dir", []string{"--scan", filepath.Join(dir, "missing"), "--names"}, commands.ExitUsage},
		{"scan target is file", []string{"--scan", filePath, "--names"}, commands.ExitUsage},
		{"invalid format with scan", []string{"--scan", dir, "--names", "--format", "xml"}, commands.ExitUsage},
		{"missing args", nil, commands.ExitUsage},
		{"valid empty names", []string{"--scan", scanCmdDir(t, map[string]string{"ok.py": "import hashlib\nhashlib.sha256(b'x')\n"}), "--names"}, commands.ExitOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runUnresolved(t, tc.args...)
			if got.code != tc.want {
				t.Fatalf("exit %d, want %d\nstdout: %s\nstderr: %s", got.code, tc.want, got.stdout, got.err)
			}
		})
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errb bytes.Buffer
	env := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	if code := commands.Run(ctx, []string{"unresolved", "--scan", dir, "--names"}, env); code != commands.ExitInterrupt {
		t.Fatalf("interrupted exit %d, want %d", code, commands.ExitInterrupt)
	}
}

func TestUnresolvedNamesSanitisation(t *testing.T) {
	longWithSpaces := "custom algorithm name with spaces that is definitely longer than sixty four characters"
	hexBlob := "0123456789abcdef0123456789abcdef"
	b64Blob := "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY="
	credURL := "https://alice:s3cr3tPass@internal.example.com/alg"
	sshName := "ecdh-custom@openssh.com"

	src := strings.Join([]string{
		"import hashlib, hmac, jwt",
		"from Crypto.Cipher import AES",
		`hmac.compare_digest("SECRET_COMPARE_TOKEN_1", "SECRET_COMPARE_TOKEN_2")`,
		`AES.new(b"SECRET_AES_KEY_MATERIAL", AES.MODE_ECB)`,
		`jwt.decode(tok, "SECRET_JWT_KEY_999", algorithms=["HS256", "CUSTOM_JWT_ALG"])`,
		`hashlib.new(dynamic_var)`,
		`hashlib.new("` + longWithSpaces + `")`,
		`hashlib.new("bad\n\t\x1b[31m_ctrl_café")`,
		`hashlib.new("` + credURL + `")`,
		`hashlib.new("` + hexBlob + `")`,
		`hashlib.new("` + b64Blob + `")`,
		`hashlib.new("` + sshName + `")`,
	}, "\n") + "\n"

	dir := scanCmdDir(t, map[string]string{"app.py": src})
	got := runUnresolved(t, "--scan", dir, "--names", "--format", "json")
	if got.code != commands.ExitOK {
		t.Fatalf("exit %d: %s", got.code, got.err)
	}

	// Non-algorithm positions and dynamic variable names must never appear.
	for _, forbidden := range []string{
		"SECRET_COMPARE_TOKEN_1", "SECRET_COMPARE_TOKEN_2",
		"SECRET_AES_KEY_MATERIAL", "SECRET_JWT_KEY_999",
		"dynamic_var", "s3cr3tPass", "alice", hexBlob, b64Blob,
	} {
		if strings.Contains(got.stdout, forbidden) {
			t.Errorf("sanitised output leaked %q:\n%s", forbidden, got.stdout)
		}
	}

	var doc struct {
		Groups []struct {
			Name  string `json:"name"`
			Count int    `json:"count"`
			First string `json:"first"`
		} `json:"groups"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &doc); err != nil {
		t.Fatalf("unmarshal: %v\n%s", err, got.stdout)
	}

	seen := map[string]int{}
	for _, g := range doc.Groups {
		seen[g.Name] = g.Count
		if !utf8.ValidString(g.Name) {
			t.Errorf("invalid UTF-8 in name %q", g.Name)
		}
		if utf8.RuneCountInString(g.Name) > 64 {
			t.Errorf("name exceeds 64 runes (%d): %q", utf8.RuneCountInString(g.Name), g.Name)
		}
		for _, r := range g.Name {
			if !unicode.IsPrint(r) {
				t.Errorf("non-printable rune %U in %q", r, g.Name)
			}
		}
	}

	if seen["CUSTOM_JWT_ALG"] != 1 {
		t.Errorf("expected CUSTOM_JWT_ALG from allowlist, got %+v", seen)
	}
	if seen[sshName] != 1 {
		t.Errorf("expected OpenSSH-style %q unredacted, got %+v", sshName, seen)
	}
	if seen["<redacted blob>"] != 2 {
		t.Errorf("expected 2 redacted blobs (hex + base64), got %+v", seen)
	}
	if seen["<redacted url>"] != 1 {
		t.Errorf("expected 1 redacted url, got %+v", seen)
	}
	wantTrunc := string([]rune(longWithSpaces)[:61]) + "..."
	if seen[wantTrunc] != 1 {
		t.Errorf("expected truncated %q, got %+v", wantTrunc, seen)
	}
	if seen["bad???[31m_ctrl_café"] != 1 {
		t.Errorf("expected control chars replaced with '?' and UTF-8 preserved, got %+v", seen)
	}
}

func TestScanExportsNeverEmitRawNames(t *testing.T) {
	const rawUnknown = "RAW_ALGO_SHOULD_NOT_LEAK_123"
	dir := scanCmdDir(t, map[string]string{
		"a.py": "import hashlib\nhashlib.new(\"" + rawUnknown + "\")\nhashlib.sha256(b\"x\")\n",
	})

	for _, format := range []string{"json", "sarif", "cbom"} {
		r := scanCmdRun(t, dir, "--format", format)
		if r.code != commands.ExitOK {
			t.Fatalf("%s exit %d: %s", format, r.code, r.err)
		}
		if strings.Contains(r.stdout, rawUnknown) {
			t.Fatalf("%s output leaked raw unknown name:\n%s", format, r.stdout)
		}
	}
}
