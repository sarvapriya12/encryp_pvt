package core_test

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"encrypinv/internal/core/export"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestUnknownNamesOnlyFromAlgorithmPositions(t *testing.T) {
	files := map[string]string{
		"a.py": `import hashlib, hmac, jwt
CONST_ALG = "CONST_UNKNOWN_HASH"
hashlib.new("LITERAL_UNKNOWN_HASH")
hashlib.new(CONST_ALG)
hashlib.new(dynamic_alg_var)
hmac.compare_digest("SECRET_TOKEN_A", "SECRET_TOKEN_B")
jwt.decode(tok, "SECRET_KEY_VALUE", algorithms=["HS256", "JWT_UNKNOWN_ALG"])
`,
		"A.java": `import javax.crypto.Cipher;
class A {
    void f(Cipher c) throws Exception {
        Cipher.getInstance("CUSTOM_CIPHER/CBC/PKCS5Padding");
        c.doFinal("SECRET_PLAINTEXT".getBytes());
    }
}
`,
		"ciphers.conf": "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256 LIST_UNKNOWN_CIPHER\n",
	}

	res, err := scan.Run(context.Background(), resolveTree(t, files), resolveKB(t), scan.DefaultReaders(), scan.Options{
		Walk: walk.Options{Git: walk.GitOff},
	})
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, f := range res.Document.Findings {
		if f.Status == finding.StatusUnknown {
			got = append(got, f.UnknownNames...)
		} else if len(f.UnknownNames) > 0 {
			t.Errorf("non-unknown finding carries UnknownNames: %+v", f)
		}
	}

	for _, want := range []string{
		"LITERAL_UNKNOWN_HASH",
		"CONST_UNKNOWN_HASH",
		"JWT_UNKNOWN_ALG",
		"CUSTOM_CIPHER/CBC/PKCS5Padding",
		"LIST_UNKNOWN_CIPHER",
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing expected unknown algorithm name %q in %v", want, got)
		}
	}

	for _, forbidden := range []string{
		"dynamic_alg_var",
		"SECRET_TOKEN_A",
		"SECRET_TOKEN_B",
		"SECRET_KEY_VALUE",
		"SECRET_PLAINTEXT",
	} {
		if slices.Contains(got, forbidden) {
			t.Errorf("unexpected non-algorithm value %q in %v", forbidden, got)
		}
	}
}

func TestUnknownNamesScopedIdentifier(t *testing.T) {
	eng := scan.NewEngine(scan.NewIndex(resolveKB(t)), scan.MatchOptions{})
	obs := []observe.Observation{
		{
			File:   "a.c",
			Lang:   "c",
			Line:   10,
			Kind:   observe.KindCall,
			Symbol: "BCryptOpenAlgorithmProvider",
			Args: []observe.Arg{
				{Kind: observe.ArgIdentifier, Value: "algHandle"},
				{Kind: observe.ArgIdentifier, Value: "BCRYPT_UNKNOWN_ALG"},
			},
		},
		{
			File:   "a.c",
			Lang:   "c",
			Line:   11,
			Kind:   observe.KindCall,
			Symbol: "BCryptOpenAlgorithmProvider",
			Args: []observe.Arg{
				{Kind: observe.ArgIdentifier, Value: "algHandle"},
				{Kind: observe.ArgExpression, Value: "pick_alg()"},
			},
		},
	}
	fs := eng.MatchFile(obs, "normal")
	if len(fs) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(fs), fs)
	}
	if !slices.Equal(fs[0].UnknownNames, []string{"BCRYPT_UNKNOWN_ALG"}) {
		t.Errorf("scoped identifier UnknownNames = %v, want [BCRYPT_UNKNOWN_ALG]", fs[0].UnknownNames)
	}
	if len(fs[1].UnknownNames) != 0 {
		t.Errorf("expression arg should not capture UnknownNames, got %v", fs[1].UnknownNames)
	}
}

func TestScanExportsByteIdenticalWithUnknownNames(t *testing.T) {
	const rawUnknown = "RAW_ALGO_SHOULD_NOT_LEAK_123"
	files := map[string]string{
		"a.py": "import hashlib\nhashlib.new(\"" + rawUnknown + "\")\nhashlib.sha256(b\"x\")\n",
	}
	kb := resolveKB(t)
	res, err := scan.Run(context.Background(), resolveTree(t, files), kb, scan.DefaultReaders(), scan.Options{
		Libraries: true,
		Walk:      walk.Options{Git: walk.GitOff},
	})
	if err != nil {
		t.Fatal(err)
	}
	foundRaw := false
	stripped := res.Document
	stripped.Findings = append([]finding.Finding(nil), res.Document.Findings...)
	for i := range stripped.Findings {
		if slices.Contains(stripped.Findings[i].UnknownNames, rawUnknown) {
			foundRaw = true
		}
		stripped.Findings[i].UnknownNames = nil
	}
	if !foundRaw {
		t.Fatalf("expected UnknownNames to carry %q in memory", rawUnknown)
	}

	var aJSON, bJSON, aSARIF, bSARIF, aCBOM, bCBOM bytes.Buffer
	if err := finding.Encode(&aJSON, res.Document); err != nil {
		t.Fatal(err)
	}
	if err := finding.Encode(&bJSON, stripped); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aJSON.Bytes(), bJSON.Bytes()) {
		t.Fatalf("scan JSON differed when UnknownNames was populated")
	}
	if _, err := export.SARIF(&aSARIF, res.Document, "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := export.SARIF(&bSARIF, stripped, "test"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aSARIF.Bytes(), bSARIF.Bytes()) {
		t.Fatalf("SARIF differed when UnknownNames was populated")
	}
	if err := export.CBOM(&aCBOM, kb, res.Document, "test"); err != nil {
		t.Fatal(err)
	}
	if err := export.CBOM(&bCBOM, kb, stripped, "test"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aCBOM.Bytes(), bCBOM.Bytes()) {
		t.Fatalf("CBOM differed when UnknownNames was populated")
	}
	for name, b := range map[string][]byte{"json": aJSON.Bytes(), "sarif": aSARIF.Bytes(), "cbom": aCBOM.Bytes()} {
		if bytes.Contains(b, []byte(rawUnknown)) {
			t.Fatalf("%s export contains raw unknown name %q", name, rawUnknown)
		}
	}
}
