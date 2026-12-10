package core_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// A function or type name that states the size, mode or hash is read, and so
// are the parts of a Java transformation.
func TestStatedFields(t *testing.T) {
	t.Parallel()
	kb := resolveKB(t)
	c := func(body string) string {
		return "#include <openssl/evp.h>\n#include <openssl/rsa.h>\nvoid f(RSA *r) { " + body + " }\n"
	}
	tests := []struct {
		name, file, src string
		want            []string
	}{
		{"C RSA bits are the second argument", "a.c", c("RSA_generate_key_ex(r, 1024, e, NULL);"), []string{"RSA/1024"}},
		{"C++ too", "a.cpp", c("RSA_generate_key_ex(r, 1024, e, NULL);"), []string{"RSA/1024"}},
		{"size in the C name", "a.c", c("EVP_aes_256_gcm();"), []string{"AES/256"}},
		{"size in the Rust type", "a.rs", "use aes_gcm::Aes128Gcm;\nfn f(k: &[u8]) { let c = Aes128Gcm::new_from_slice(k); }\n", []string{"AES/128"}},
		{"yaml bare version", "a.yml", "tls:\n  min_version: \"1.0\"\n", []string{"TLS-1.0"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := flowAnswers(t, kb, tc.file, tc.src)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v\n%s", got, tc.want, tc.src)
			}
		})
	}
}

func openSSHBlock(keyType string) []byte {
	str := func(b []byte, s []byte) []byte { return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...) }
	pub := str(nil, []byte(keyType))
	b := []byte("openssh-key-v1\x00")
	b = str(str(str(b, []byte("none")), []byte("none")), nil)
	b = binary.BigEndian.AppendUint32(b, 1)
	return str(b, pub)
}

// Only key-shaped DER counts as a key. A revocation list reports its signature,
// parameters report nothing, and a key of an unknown algorithm stays unknown.
func TestDERThatIsNotAKey(t *testing.T) {
	t.Parallel()
	kb := resolveKB(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"}, KeyUsage: x509.KeyUsageCRLSign,
		IsCA: true, BasicConstraintsValid: true, SubjectKeyId: []byte{1}, NotAfter: time.Unix(2000000000, 0)}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1)}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "t"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	params, err := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}})
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3, 4}}, asn1.BitString{Bytes: []byte{1, 2}, BitLength: 16}})
	if err != nil {
		t.Fatal(err)
	}
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	tests := []struct {
		name, file, src string
		want            []string
	}{
		{"revocation list", "a.pem", block("X509 CRL", crl), []string{"ECDSA"}},
		{"certificate request", "a.pem", block("CERTIFICATE REQUEST", csr), []string{"ECDSA/256"}},
		{"parameters block", "a.pem", block("EC PARAMETERS", []byte{6, 8, 42, 134, 72, 206, 61, 3, 1, 7}), nil},
		{"algorithm identifier file", "a.der", string(params), nil},
		{"unknown key algorithm", "a.der", string(unknown), []string{"unknown"}},
		{"openssh key", "id_test.pem", block("OPENSSH PRIVATE KEY", openSSHBlock("ssh-ed25519")), []string{"Ed25519"}},
		{"truncated openssh key", "id_test.pem", block("OPENSSH PRIVATE KEY", openSSHBlock("ssh-ed25519")[:20]), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := flowAnswers(t, kb, tc.file, tc.src)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// A file whose library imports are all unclassified gets one note, not one per
// import.
func TestOneLibraryNotePerFile(t *testing.T) {
	t.Parallel()
	got := flowAnswersWithLibraries(t, resolveKB(t), "a.py",
		"from cryptography.hazmat.primitives import hashes\nfrom cryptography.hazmat.primitives import padding\nimport nacl.secret\n")
	if len(got) != 1 || got[0] != "unknown" {
		t.Errorf("got %v, want one unknown", got)
	}
}
