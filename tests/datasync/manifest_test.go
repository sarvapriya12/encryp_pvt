package datasync_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/datasync"
)

func policy(keys ...ed25519.PublicKey) datasync.Policy {
	return datasync.Policy{Keys: keys, Now: testNow, ToolVersion: "1.0.0", SchemaVersion: knowledge.SchemaVersion}
}

func validPkg(t testing.TB, sk ed25519.PrivateKey) pkg {
	return makePkg(t, treeRev(t, 1), "2026.12.1", sk, nil)
}

func TestVersionOrder(t *testing.T) {
	t.Parallel()
	cases := []struct {
		a, b string
		want int
	}{
		{"2026.12.1", "2026.12.1", 0},
		{"2026.12", "2026.12.0", 0},
		{"2026.12.2", "2026.12.10", -1},
		{"2027.1.0", "2026.12.99", 1},
		{"1.0.0.1", "1.0.0", 1},
	}
	for _, c := range cases {
		got, err := datasync.CompareVersions(c.a, c.b)
		if err != nil || got != c.want {
			t.Errorf("Compare(%q,%q) = %d, %v; want %d", c.a, c.b, got, err, c.want)
		}
	}
	for _, bad := range []string{"", "v1.0", "1..2", "1.2.3.4.5", "1.-2", "../1", "1.2/3", "1e3", "1.2 ", "1234567890.1", "١.٢"} {
		if _, err := datasync.ParseVersion(bad); err == nil {
			t.Errorf("ParseVersion(%q) accepted", bad)
		}
	}
	if v, ok := datasync.ParseToolVersion("v0.3.1-rc1+build"); !ok || v.Compare(datasync.Version{0, 3, 1}) != 0 {
		t.Errorf("tool version parse: %v %v", v, ok)
	}
	if _, ok := datasync.ParseToolVersion("dev"); ok {
		t.Error("dev must not parse as a version")
	}
}

func TestVerifyManifestAccepts(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	p := validPkg(t, sk)
	m, err := datasync.VerifyManifest(p.Manifest, policy(pub))
	if err != nil {
		t.Fatal(err)
	}
	if m.Version != "2026.12.1" || m.Bundle.SHA256 != datasync.BundleHash(p.Bundle) {
		t.Fatalf("manifest = %+v", m)
	}
}

// Both embedded keys are trusted (rotation): a manifest signed by the backup
// key verifies, and so does one signed by both.
func TestBackupKeyAndDualSignature(t *testing.T) {
	t.Parallel()
	pubA, skA := newKey(t)
	pubB, skB := newKey(t)
	m := validPkg(t, skA).M
	raw, err := datasync.SignManifest(m, datasync.Signer{Label: "backup", Key: skB})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := datasync.VerifyManifest(raw, policy(pubA, pubB)); err != nil {
		t.Fatalf("backup-signed manifest rejected: %v", err)
	}
	raw, _ = datasync.SignManifest(m, datasync.Signer{Label: "primary", Key: skA}, datasync.Signer{Label: "backup", Key: skB})
	if _, err := datasync.VerifyManifest(raw, policy(pubB)); err != nil {
		t.Fatalf("dual-signed manifest rejected by the backup key alone: %v", err)
	}
}

func TestVerifyManifestRejects(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	otherPub, otherSk := newKey(t)
	good := validPkg(t, sk)

	resign := func(mut func(*datasync.Manifest)) []byte {
		return makePkg(t, treeRev(t, 1), "2026.12.1", sk, mut).Manifest
	}
	flipPayload := func() []byte {
		var env datasync.Envelope
		if err := json.Unmarshal(good.Manifest, &env); err != nil {
			t.Fatal(err)
		}
		pl, _ := base64.StdEncoding.DecodeString(env.Payload)
		pl = bytes.Replace(pl, []byte("test data"), []byte("evil data"), 1)
		env.Payload = base64.StdEncoding.EncodeToString(pl)
		out, _ := json.Marshal(env)
		return out
	}
	flipSig := func() []byte {
		var env datasync.Envelope
		_ = json.Unmarshal(good.Manifest, &env)
		sig, _ := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
		sig[0] ^= 1
		env.Signatures[0].Sig = base64.StdEncoding.EncodeToString(sig)
		out, _ := json.Marshal(env)
		return out
	}
	pol := func(f func(*datasync.Policy)) datasync.Policy {
		p := policy(pub)
		if f != nil {
			f(&p)
		}
		return p
	}
	cases := []struct {
		name string
		raw  []byte
		pol  datasync.Policy
		want error
	}{
		{"tampered payload", flipPayload(), pol(nil), datasync.ErrSignature},
		{"tampered signature", flipSig(), pol(nil), datasync.ErrSignature},
		{"wrong key", good.Manifest, policy(otherPub), datasync.ErrSignature},
		{"signed by a stranger", resign(nil), policy(otherPub), datasync.ErrSignature},
		{"no keys embedded", good.Manifest, policy(), datasync.ErrNoKeys},
		{"expired", good.Manifest, pol(func(p *datasync.Policy) { p.Now = testNow.Add(61 * 24 * time.Hour) }), datasync.ErrExpired},
		{"expires exactly now", good.Manifest, pol(func(p *datasync.Policy) { p.Now = good.M.ExpiresAt }), datasync.ErrExpired},
		{"issued in the future", resign(func(m *datasync.Manifest) {
			m.IssuedAt = testNow.Add(72 * time.Hour)
			m.ExpiresAt = testNow.Add(90 * 24 * time.Hour)
		}), pol(nil), datasync.ErrNotYetValid},
		{"older than the data in use", good.Manifest, pol(func(p *datasync.Policy) { p.CurrentVersion = "2026.12.2" }), datasync.ErrRollback},
		{"equal to the data in use", good.Manifest, pol(func(p *datasync.Policy) { p.CurrentVersion = "2026.12.1" }), datasync.ErrUpToDate},
		{"wrong schema", resign(func(m *datasync.Manifest) { m.SchemaVersion = 2 }), pol(nil), datasync.ErrSchema},
		{"tool too old", resign(func(m *datasync.Manifest) { m.MinToolVersion = "2.0.0" }), pol(nil), datasync.ErrToolTooOld},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := datasync.VerifyManifest(c.raw, c.pol)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}

	// Things that are fine on their own.
	if _, err := datasync.VerifyManifest(good.Manifest, pol(func(p *datasync.Policy) { p.Now = testNow.Add(500 * 24 * time.Hour); p.AllowExpired = true })); err != nil {
		t.Errorf("AllowExpired must accept an expired manifest: %v", err)
	}
	if _, err := datasync.VerifyManifest(resign(func(m *datasync.Manifest) { m.MinToolVersion = "2.0.0" }), pol(func(p *datasync.Policy) { p.ToolVersion = "dev" })); err != nil {
		t.Errorf("a development build is not held back by min_tool_version: %v", err)
	}
	_ = otherSk
}

// Signed but malformed payloads are rejected by the parser, not trusted.
func TestSignedButMalformedPayloads(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	base := validPkg(t, sk).M
	enc := func(mut func(m map[string]any)) []byte {
		b, _ := json.Marshal(base)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		mut(m)
		out, _ := json.Marshal(m)
		return out
	}
	long := strings.Repeat("x", datasync.MaxSummaryRunes+1)
	cases := map[string][]byte{
		"unknown field":        enc(func(m map[string]any) { m["extra"] = 1 }),
		"format 2":             enc(func(m map[string]any) { m["format"] = 2 }),
		"bad version":          enc(func(m map[string]any) { m["version"] = "../../x" }),
		"bad severity":         enc(func(m map[string]any) { m["severity"] = "urgent" }),
		"escape in summary":    enc(func(m map[string]any) { m["summary"] = "hi \x1b[2J" }),
		"newline in summary":   enc(func(m map[string]any) { m["summary"] = "a\nb" }),
		"long summary":         enc(func(m map[string]any) { m["summary"] = long }),
		"bundle name path":     enc(func(m map[string]any) { m["bundle"].(map[string]any)["name"] = "../evil.json" }),
		"bundle name url":      enc(func(m map[string]any) { m["bundle"].(map[string]any)["name"] = "https://evil.example/x.json" }),
		"bundle name not json": enc(func(m map[string]any) { m["bundle"].(map[string]any)["name"] = "knowledge.exe" }),
		"upper-case hash":      enc(func(m map[string]any) { m["bundle"].(map[string]any)["sha256"] = strings.Repeat("A", 64) }),
		"short hash":           enc(func(m map[string]any) { m["bundle"].(map[string]any)["sha256"] = "abcd" }),
		"zero size":            enc(func(m map[string]any) { m["bundle"].(map[string]any)["size"] = 0 }),
		"huge size":            enc(func(m map[string]any) { m["bundle"].(map[string]any)["size"] = int64(1) << 40 }),
		"expiry before issue":  enc(func(m map[string]any) { m["expires_at"] = m["issued_at"] }),
		"ten-year validity":    enc(func(m map[string]any) { m["expires_at"] = testNow.Add(3650 * 24 * time.Hour).Format(time.RFC3339) }),
		"trailing data":        append(enc(func(map[string]any) {}), []byte(` {}`)...),
		"not json":             []byte("hello"),
		"empty":                {},
	}
	for name, payload := range cases {
		t.Run(name, func(t *testing.T) {
			raw, err := datasync.SignPayload(payload, datasync.Signer{Label: "primary", Key: sk})
			if err != nil {
				t.Fatal(err)
			}
			_, err = datasync.VerifyManifest(raw, policy(pub))
			if !errors.Is(err, datasync.ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
	// SignManifest refuses to sign what the verifier would refuse.
	bad := base
	bad.Summary = "x\x1b[0m"
	if _, err := datasync.SignManifest(bad, datasync.Signer{Label: "primary", Key: sk}); err == nil {
		t.Error("SignManifest signed a summary with a control character")
	}
}

func TestEnvelopeRejects(t *testing.T) {
	t.Parallel()
	pub, sk := newKey(t)
	good := validPkg(t, sk)
	for name, raw := range map[string][]byte{
		"empty":         {},
		"oversize":      bytes.Repeat([]byte(" "), datasync.MaxManifestBytes+1),
		"unknown field": []byte(`{"format":1,"payload":"","signatures":[],"x":1}`),
		"no signatures": []byte(`{"format":1,"payload":"e30=","signatures":[]}`),
		"format 9":      bytes.Replace(good.Manifest, []byte(`"format": 1`), []byte(`"format": 9`), 1),
		"bad base64":    []byte(`{"format":1,"payload":"@@@","signatures":[{"key":"primary","sig":"AAAA"}]}`),
		"bad label":     []byte(`{"format":1,"payload":"e30=","signatures":[{"key":"a b","sig":"AAAA"}]}`),
	} {
		if _, err := datasync.VerifyManifest(raw, policy(pub)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestShippedConfigHoldsTheReleaseKeys(t *testing.T) {
	t.Parallel()
	cfg, err := datasync.LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	keys, err := cfg.Keys()
	if err != nil || len(keys) != 2 {
		t.Fatalf("shipped config must hold the primary and the backup key: %v %v", keys, err)
	}
	if strings.HasSuffix(cfg.BaseURL, ".invalid") {
		t.Fatalf("shipped base URL is still a placeholder: %s", cfg.BaseURL)
	}
	if _, err := datasync.CheckBaseURL(cfg.BaseURL); err != nil {
		t.Fatal(err)
	}
}

func TestConfigExtraKeysAndURLOverride(t *testing.T) {
	t.Parallel()
	pub, _ := newKey(t)
	env := map[string]string{
		datasync.EnvExtraKeys: hexOf(pub) + " , ",
		datasync.EnvDataURL:   "https://mirror.example.invalid/data/",
	}
	cfg, err := datasync.LoadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	keys, err := cfg.Keys()
	if err != nil || len(keys) != 3 || !keys[2].Equal(pub) { // the two embedded keys, then the extra one
		t.Fatalf("keys = %v, %v", keys, err)
	}
	if cfg.BaseURL != "https://mirror.example.invalid/data" {
		t.Fatalf("base url = %s", cfg.BaseURL)
	}
	env[datasync.EnvExtraKeys] = "nothex"
	cfg, _ = datasync.LoadConfig(func(k string) string { return env[k] })
	if _, err := cfg.Keys(); err == nil {
		t.Error("a malformed extra key must be an error, not ignored")
	}
}

func TestBaseURLRules(t *testing.T) {
	t.Parallel()
	for _, ok := range []string{"https://updates.example.invalid", "http://127.0.0.1:8080", "http://localhost:9", "http://[::1]:9/x"} {
		if _, err := datasync.CheckBaseURL(ok); err != nil {
			t.Errorf("%s rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"http://updates.example.invalid", "http://127.evil.example", "ftp://x.example", "file:///etc/passwd",
		"https://user:pw@x.example", "https://x.example/?q=1", "https://x.example/#f", "x.example", "",
	} {
		if _, err := datasync.CheckBaseURL(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func hexOf(k ed25519.PublicKey) string {
	const digits = "0123456789abcdef"
	var b strings.Builder
	for _, c := range k {
		b.WriteByte(digits[c>>4])
		b.WriteByte(digits[c&15])
	}
	return b.String()
}

// FuzzManifest feeds arbitrary bytes to every parser on the manifest path. The
// verifier must never panic, and anything it accepts must satisfy the
// invariants the rest of the code relies on. Inputs are also signed with a
// throwaway key and sent through the whole path, so the post-signature payload
// parser is fuzzed too, not only the envelope parser.
func FuzzManifest(f *testing.F) {
	pub, sk := newKey(f)
	good := makePkg(f, treeRev(f, 1), "2026.12.1", sk, nil)
	f.Add(good.Manifest)
	var env datasync.Envelope
	_ = json.Unmarshal(good.Manifest, &env)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	f.Add(payload)
	f.Add([]byte(`{"format":1,"payload":"e30=","signatures":[{"key":"primary","sig":"AAAA"}]}`))
	f.Add([]byte(`{"format":1,"version":"1.2.3","issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-02-01T00:00:00Z","schema_version":1,"severity":"normal","summary":"","bundle":{"name":"a.json","sha256":"` + strings.Repeat("a", 64) + `","size":1}}`))
	f.Add([]byte{})
	f.Add([]byte("\x00\xff{{{["))

	pol := policy(pub)
	f.Fuzz(func(t *testing.T, in []byte) {
		check := func(m *datasync.Manifest, err error, what string) {
			if err != nil {
				return
			}
			if m == nil {
				t.Fatalf("%s: nil manifest without an error", what)
			}
			if _, e := datasync.ParseVersion(m.Version); e != nil {
				t.Fatalf("%s accepted bad version %q", what, m.Version)
			}
			if strings.ContainsAny(m.Bundle.Name, `/\:`) || !strings.HasSuffix(m.Bundle.Name, ".json") {
				t.Fatalf("%s accepted bundle name %q", what, m.Bundle.Name)
			}
			if m.Bundle.Size < 1 || m.Bundle.Size > datasync.MaxBundleBytes || len(m.Bundle.SHA256) != 64 {
				t.Fatalf("%s accepted bundle ref %+v", what, m.Bundle)
			}
			for _, r := range m.Summary {
				if r < 0x20 || r == 0x7f {
					t.Fatalf("%s accepted a control character in the summary", what)
				}
			}
			if m.Severity != datasync.SeverityNormal && m.Severity != datasync.SeverityCritical {
				t.Fatalf("%s accepted severity %q", what, m.Severity)
			}
			if !m.ExpiresAt.After(m.IssuedAt) {
				t.Fatalf("%s accepted expires_at <= issued_at", what)
			}
		}
		_, _ = datasync.ParseEnvelope(in)
		m, err := datasync.ParseManifest(in)
		check(m, err, "ParseManifest")
		m, err = datasync.VerifyManifest(in, pol)
		check(m, err, "VerifyManifest(raw)")
		// A random input must not verify: nobody holds the throwaway key.
		if err == nil && !bytes.Equal(in, good.Manifest) {
			var e datasync.Envelope
			if json.Unmarshal(in, &e) == nil && e.Payload != env.Payload {
				t.Fatalf("an unsigned input verified: %q", in)
			}
		}
		signed, serr := datasync.SignPayload(in, datasync.Signer{Label: "primary", Key: sk})
		if serr == nil {
			m, err = datasync.VerifyManifest(signed, pol)
			check(m, err, "VerifyManifest(signed)")
		}
	})
}
