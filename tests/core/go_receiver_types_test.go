package core_test

import (
	"slices"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

func TestGoReceiverTypesAcceptance(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"accept.go": `package p

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

type server struct {
	key *ecdsa.PrivateKey
}

func (s *server) signField(d []byte) {
	_, _ = s.key.Sign(rand.Reader, d, nil)
}

func signCtor(d []byte) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = err
	_, _ = k.Sign(rand.Reader, d, nil)
}

type key struct{}

func (k key) Sign(r, d, o any) {}

func negativeLocal(d []byte) {
	var k key
	k.Sign(rand.Reader, d, nil)
}

func negativeUnknown() {
	k := load()
	k.Sign()
}

func interfaceSigner(d []byte) {
	var s crypto.Signer
	_, _ = s.Sign(rand.Reader, d, nil)
}
`,
	})
	res := resolveScan(t, dir, scan.Options{})

	// 1. Struct field s.key.Sign -> resolved ECDSA, quantum-vulnerable.
	fField := resolveOne(t, res, "accept.go", 15)
	if fField.Status != finding.StatusResolved || fField.Algorithm != "ECDSA" || fField.Role != "sign" || !slices.Contains(fField.Flags, "quantum-vulnerable") {
		t.Errorf("s.key.Sign: got %+v", fField)
	}

	// 2. Constructor k, err := ecdsa.GenerateKey(...); k.Sign(...) -> resolved ECDSA, quantum-vulnerable.
	fCtor := resolveOne(t, res, "accept.go", 21)
	if fCtor.Status != finding.StatusResolved || fCtor.Algorithm != "ECDSA" || fCtor.Role != "sign" || !slices.Contains(fCtor.Flags, "quantum-vulnerable") {
		t.Errorf("k.Sign after GenerateKey: got %+v", fCtor)
	}

	// 3. Negatives: local struct key and unknown load().
	if fs := resolveAt(res, "accept.go", 30); len(fs) != 0 {
		t.Errorf("local key.Sign matched: %+v", fs)
	}
	if fs := resolveAt(res, "accept.go", 35); len(fs) != 0 {
		t.Errorf("unknown load().Sign matched: %+v", fs)
	}

	// 4. Interface crypto.Signer.Sign -> unknown sign finding.
	fIface := resolveOne(t, res, "accept.go", 40)
	if fIface.Status != finding.StatusUnknown || fIface.Role != "sign" || !strings.Contains(fIface.Detail, "interface; the key type is chosen at runtime") {
		t.Errorf("crypto.Signer.Sign: got %+v", fIface)
	}
}

func TestGoReceiverTypesAllBindingsAndConflicts(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"all.go": `package p

import (
	"crypto"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
)

var pkgKey *ecdsa.PrivateKey

type outer struct {
	inner holder
}

type holder struct {
	key *ecdsa.PrivateKey
}

func pkgVarSign(d []byte) {
	_, _ = pkgKey.Sign(rand.Reader, d, nil)
}

func compositeVarSign(d []byte) {
	k1 := ecdsa.PrivateKey{}
	_, _ = k1.Sign(rand.Reader, d, nil)
	k2 := &ecdsa.PrivateKey{}
	_, _ = k2.Sign(rand.Reader, d, nil)
}

func paramMethods(ed ed25519.PrivateKey, rk *rsa.PrivateKey, dh *ecdh.PrivateKey, pub *ecdh.PublicKey, aead cipher.AEAD, d []byte) {
	_, _ = ed.Sign(rand.Reader, d, crypto.Hash(0))
	_, _ = rk.Sign(rand.Reader, d, crypto.SHA256)
	_, _ = rk.Decrypt(rand.Reader, d, nil)
	_, _ = dh.ECDH(pub)
	_ = aead.Seal(nil, d, d, nil)
	_, _ = aead.Open(nil, d, d, nil)
}

func rsaCtor(d []byte) {
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	_ = err
	_, _ = rk.Sign(rand.Reader, d, crypto.SHA256)
	_, _ = rk.Decrypt(rand.Reader, d, nil)
}

func conflictDecls(cond bool, d []byte) {
	if cond {
		k := &ecdsa.PrivateKey{}
		_ = k
	} else {
		k := &rsa.PrivateKey{}
		_ = k
	}
	var k *ecdsa.PrivateKey
	_, _ = k.Sign(rand.Reader, d, nil)
}

func conflictAssign(d []byte) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	_ = err
	k = loadKey()
	_, _ = k.Sign(rand.Reader, d, nil)
}

func twoFieldLimit(o outer, d []byte) {
	_, _ = o.inner.key.Sign(rand.Reader, d, nil)
}
`,
	})
	res := resolveScan(t, dir, scan.Options{})

	wantResolved := []struct {
		line int
		alg  string
		role string
	}{
		{24, "ECDSA", "sign"},
		{29, "ECDSA", "sign"},
		{31, "ECDSA", "sign"},
		{35, "Ed25519", "sign"},
		{36, "RSA", "sign"},
		{37, "RSA", "decrypt"},
		{38, "ECDH", "key-agree"},
		{46, "RSA", "sign"},
		{47, "RSA", "decrypt"},
	}
	for _, tc := range wantResolved {
		f := resolveOne(t, res, "all.go", tc.line)
		if f.Status != finding.StatusResolved || f.Algorithm != tc.alg || f.Role != tc.role {
			t.Errorf("line %d: got %+v, want resolved %s %s", tc.line, f, tc.alg, tc.role)
		}
	}

	seal := resolveOne(t, res, "all.go", 39)
	if seal.Status != finding.StatusUnknown || seal.Role != "encrypt" || !strings.Contains(seal.Detail, "interface; the cipher is chosen at construction") {
		t.Errorf("aead.Seal: got %+v", seal)
	}
	open := resolveOne(t, res, "all.go", 40)
	if open.Status != finding.StatusUnknown || open.Role != "decrypt" || !strings.Contains(open.Detail, "interface; the cipher is chosen at construction") {
		t.Errorf("aead.Open: got %+v", open)
	}

	// Conflicting reader-level declarations produce no guessed type (and no binding match on k.Sign).
	if fs := resolveAt(res, "all.go", 59); len(fs) != 0 {
		t.Errorf("conflicting decls guessed: %+v", fs)
	}

	// Constructor overwritten with unknown loadKey() -> receiver-type-conflict unknown finding.
	conf := resolveOne(t, res, "all.go", 66)
	if conf.Status != finding.StatusUnknown || conf.Rule != "receiver-type-conflict" {
		t.Errorf("conflicting ctor assignment: got %+v", conf)
	}

	// Two struct fields deep is not followed.
	if fs := resolveAt(res, "all.go", 70); len(fs) != 0 {
		t.Errorf("two-field chain matched: %+v", fs)
	}
}

func TestGoReaderReceiverTypesAndMultiAssign(t *testing.T) {
	t.Parallel()
	obs := goreaderRead(t, "recv.go", `package p

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

type box struct {
	key *ecdsa.PrivateKey
}

func (b *box) use(d []byte) {
	_, _ = b.key.Sign(rand.Reader, d, nil)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = k, err
}
`)
	goreaderOne(t, obs, observe.KindCall, "crypto/ecdsa.PrivateKey.Sign")

	var kAssign, errAssign *observe.Observation
	for i := range obs {
		o := &obs[i]
		if o.Kind == observe.KindAssignment && o.Line == 15 {
			switch o.Symbol {
			case "k":
				kAssign = o
			case "err":
				errAssign = o
			}
		}
	}
	if kAssign == nil || !strings.Contains(kAssign.Raw, "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)") {
		t.Fatalf("first LHS assignment Raw missing call: %+v", kAssign)
	}
	if len(kAssign.Args) != 1 || kAssign.Args[0].Kind != observe.ArgUnknown {
		t.Fatalf("first LHS assignment arg should stay unknown: %+v", kAssign.Args)
	}
	if errAssign == nil || errAssign.Raw != "err" {
		t.Fatalf("second LHS assignment should keep Raw=err: %+v", errAssign)
	}
}
