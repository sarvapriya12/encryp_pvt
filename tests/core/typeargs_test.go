package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestStripTypeArgs(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"hkdf::Hkdf::<sha2::Sha256>::new": "hkdf::Hkdf::new",
		"cbc::Encryptor::<Aes256>::new":   "cbc::Encryptor::new",
		"pbkdf2::pbkdf2_hmac::<Sha256>":   "pbkdf2::pbkdf2_hmac",
		"a::B::<C<D, E>>::f":              "a::B::f",
		"plain::symbol":                   "plain::symbol",
		"unbalanced::<A":                  "unbalanced::<A",
		"closing>only":                    "closing>only",
		"java.util.List<String>.of":       "java.util.List.of",
		"Vec::<u8>::new":                  "Vec::new",
	} {
		if got := knowledge.StripTypeArgs(in); got != want {
			t.Errorf("StripTypeArgs(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFirstTypeArg(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"hkdf::Hkdf::<Sha256>::new":       "Sha256",
		"hkdf::Hkdf::<sha2::Sha256>::new": "Sha256",
		"a::B::<C<D>, E>::f":              "", // a nested argument is not a plain name
		"a::B::<C, E>::f":                 "C",
		"a::B::<&'a T>::f":                "",
		"plain::symbol":                   "",
	} {
		if got := knowledge.FirstTypeArg(in); got != want {
			t.Errorf("FirstTypeArg(%q) = %q, want %q", in, got, want)
		}
	}
}

// A binding written without type arguments matches every spelling of them, reads
// the hash or key size the argument names, and states nothing for one it cannot
// name. A binding written with them keeps winning over the bare one.
func TestTypeArgBindingEndToEnd(t *testing.T) {
	t.Parallel()
	src := "use hkdf::Hkdf;\nuse sha2::Sha256;\nfn f(k:&[u8]) {\n" +
		" let a = Hkdf::<Sha256>::new(None, k);\n" + // 4
		" let b = Hkdf::<sha2::Sha256>::new(None, k);\n" + // 5
		" let c = Hkdf::<Digest>::new(None, k);\n" + // 6: a generic digest
		" let d = cbc::Encryptor::<Aes256>::new(k, k);\n" + // 7
		" let e = pbkdf2::pbkdf2_hmac::<Sha256>(k, k, 1, k);\n" + // 8: bound as written
		"}\n"
	res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{"src/a.rs": src}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	at := func(line int) finding.Finding {
		t.Helper()
		for _, f := range res.Document.Findings {
			if f.File == "src/a.rs" && f.Line == line {
				return f
			}
		}
		t.Fatalf("no finding on line %d: %+v", line, res.Document.Findings)
		return finding.Finding{}
	}
	if f := at(4); f.Algorithm != "HKDF" || f.Hash != "SHA-256" {
		t.Errorf("Hkdf::<Sha256>: %s hash %q", f.Algorithm, f.Hash)
	}
	if f := at(5); f.Algorithm != "HKDF" || f.Hash != "SHA-256" {
		t.Errorf("Hkdf::<sha2::Sha256>: %s hash %q", f.Algorithm, f.Hash)
	}
	if f := at(6); f.Algorithm != "HKDF" || f.Hash != "" {
		t.Errorf("Hkdf::<Digest> must be HKDF with no stated hash: %s hash %q", f.Algorithm, f.Hash)
	}
	if f := at(7); f.KeyBits != 256 {
		t.Errorf("cbc::Encryptor::<Aes256>: key bits %d, want 256", f.KeyBits)
	}
	if f := at(8); f.Rule != "rust-pbkdf2-pbkdf2-hmac-sha256" {
		t.Errorf("a binding written with its type argument must still win, got %s", f.Rule)
	}
}
