package core_test

import (
	"context"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

func TestProtocolUnknownBindingsAndNearMisses(t *testing.T) {
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	reader := scan.DefaultReaders()
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	cases := []struct{ src, rule string }{
		{"import jwt\njwt.decode(token, key, algorithms=['RS256', 'ES256'])", "python-pyjwt-decode-control"},
		{"import pyotp\npyotp.TOTP(secret)", "python-pyotp-totp-constructor"},
		{"import asyncssh\nasyncssh.connect(host)", "python-asyncssh-connect"},
		{"import asyncssh\nasyncssh.get_server_host_key(host)", "python-asyncssh-host-key"},
	}
	for _, tc := range cases {
		obs, err := reader.Read(context.Background(), observe.File{Path: "app.py", Lang: "python", Content: []byte(tc.src)})
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, f := range engine.MatchFile(obs, "normal") {
			if f.Rule == tc.rule {
				if f.Status != finding.StatusUnknown || f.Detail == "" {
					t.Fatalf("%s guessed an algorithm: %+v", tc.rule, f)
				}
				if tc.rule == "python-pyjwt-decode-control" && len(f.AllowedAlgorithms) != 2 {
					t.Fatalf("JWT allowlist lost: %+v", f)
				}
				found = true
			}
		}
		if !found {
			t.Errorf("%s did not match: %+v", tc.rule, obs)
		}
	}
	obs, err := reader.Read(context.Background(), observe.File{Path: "app.py", Lang: "python", Content: []byte("lookalike.decode(token)\nlookalike.TOTP(secret)\nlookalike.connect(host)")})
	if err != nil {
		t.Fatal(err)
	}
	if got := engine.MatchFile(obs, "normal"); len(got) != 0 {
		t.Fatalf("lookalikes matched: %+v", got)
	}
}

func TestHmacCompareDigestLoadPemAndJwtInert(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	reader := scan.DefaultReaders()
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})

	// 1. hmac.compare_digest: security-control, unknown algorithm.
	obs, err := reader.Read(context.Background(), observe.File{
		Path: "a.py", Lang: "python",
		Content: []byte("import hmac\nhmac.compare_digest(mac1, mac2)\nlookalike.compare_digest(a, b)\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	fs := engine.MatchFile(obs, "normal")
	if len(fs) != 1 || fs[0].Line != 2 || fs[0].Rule != "python-hmac-compare-digest" ||
		fs[0].Kind != "security-control" || fs[0].Status != finding.StatusUnknown ||
		!strings.Contains(fs[0].Detail, "MAC or token") {
		t.Fatalf("hmac.compare_digest findings: %+v", fs)
	}

	// 2. load_pem_public_key: unknown algorithm because key type is in the key data.
	obs, err = reader.Read(context.Background(), observe.File{
		Path: "b.py", Lang: "python",
		Content: []byte("from cryptography.hazmat.primitives.serialization import load_pem_public_key\nload_pem_public_key(pem)\nlookalike.load_pem_public_key(pem)\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	fs = engine.MatchFile(obs, "normal")
	if len(fs) != 1 || fs[0].Line != 2 ||
		fs[0].Rule != "python-cryptography-hazmat-primitives-serialization-load-pem-public-key" ||
		fs[0].Status != finding.StatusUnknown || fs[0].Detail != "key type is in the key data" {
		t.Fatalf("load_pem_public_key findings: %+v", fs)
	}

	// 3. jwt.InvalidTokenError is inert in the jwt namespace: no findings and no unmodeled leads.
	obs, err = reader.Read(context.Background(), observe.File{
		Path: "c.py", Lang: "python",
		Content: []byte("import jwt\nraise jwt.InvalidTokenError('bad token')\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if fs := engine.MatchFile(obs, "normal"); len(fs) != 0 {
		t.Errorf("jwt.InvalidTokenError produced findings: %+v", fs)
	}
	if leads := engine.LeadsFile(obs); len(leads) != 0 {
		t.Errorf("jwt.InvalidTokenError produced unmodeled leads: %+v", leads)
	}
}
