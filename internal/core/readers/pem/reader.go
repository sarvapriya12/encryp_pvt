package pem

import (
	"bytes"
	"context"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	stdpem "encoding/pem"
	"fmt"
	"strings"
	"time"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

type Reader struct{}

func New() observe.Reader { return Reader{} }
func fact(name, value string, kind observe.LitType) observe.Arg {
	return observe.Arg{Kind: observe.ArgLiteral, LitType: kind, Name: name, Value: value}
}
func keyFacts(v any) []observe.Arg {
	switch k := v.(type) {
	case *rsa.PrivateKey:
		return []observe.Arg{fact("key_type", "RSA", observe.LitString), fact("key_bits", fmt.Sprint(k.N.BitLen()), observe.LitNumber)}
	case *rsa.PublicKey:
		return []observe.Arg{fact("key_type", "RSA", observe.LitString), fact("key_bits", fmt.Sprint(k.N.BitLen()), observe.LitNumber)}
	case *ecdsa.PrivateKey:
		return []observe.Arg{fact("key_type", "ECDSA", observe.LitString), fact("key_bits", fmt.Sprint(k.Curve.Params().BitSize), observe.LitNumber), fact("curve", k.Curve.Params().Name, observe.LitString)}
	case *ecdsa.PublicKey:
		return []observe.Arg{fact("key_type", "ECDSA", observe.LitString), fact("key_bits", fmt.Sprint(k.Curve.Params().BitSize), observe.LitNumber), fact("curve", k.Curve.Params().Name, observe.LitString)}
	case *dsa.PublicKey:
		return []observe.Arg{fact("key_type", "DSA", observe.LitString), fact("key_bits", fmt.Sprint(k.P.BitLen()), observe.LitNumber)}
	case *ecdh.PublicKey:
		return ecdhFacts(k.Curve())
	case *ecdh.PrivateKey:
		return ecdhFacts(k.Curve())
	case ed25519.PrivateKey:
		return []observe.Arg{fact("key_type", "Ed25519", observe.LitString), fact("key_bits", fmt.Sprint(len(k.Seed())*8), observe.LitNumber)}
	case ed25519.PublicKey:
		return []observe.Arg{fact("key_type", "Ed25519", observe.LitString), fact("key_bits", fmt.Sprint(len(k)*8), observe.LitNumber)}
	}
	return nil
}

// signed reads the outer signature identifier of a certificate, request or CRL.
func signed(der []byte) []observe.Arg {
	var outer struct {
		Body           asn1.RawValue
		Signature      struct{ Algorithm asn1.ObjectIdentifier }
		SignatureValue asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &outer); err == nil {
		return []observe.Arg{fact("signature_oid", outer.Signature.Algorithm.String(), observe.LitString)}
	}
	return nil
}

type algorithmID struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// unparsedKey tells whether DER that no parser accepted has the shape of a key:
// a public key (algorithm, bit string), a PKCS #8 private key (version,
// algorithm, octets) or an encrypted one (algorithm, octets). The algorithm
// identifier is reported; anything else is not a key.
func unparsedKey(der []byte) []observe.Arg {
	var public struct {
		Algorithm algorithmID
		Key       asn1.BitString
	}
	var private struct {
		Version   int
		Algorithm algorithmID
		Key       []byte
	}
	var encrypted struct {
		Algorithm algorithmID
		Data      []byte
	}
	var oid asn1.ObjectIdentifier
	what := ""
	if rest, err := asn1.Unmarshal(der, &public); err == nil && len(rest) == 0 {
		oid, what = public.Algorithm.Algorithm, "public key"
	} else if _, err := asn1.Unmarshal(der, &private); err == nil {
		oid, what = private.Algorithm.Algorithm, "private key"
	} else if rest, err := asn1.Unmarshal(der, &encrypted); err == nil && len(rest) == 0 {
		oid, what = encrypted.Algorithm.Algorithm, "encrypted private key"
	}
	if what == "" {
		return nil
	}
	return []observe.Arg{fact("key_type", oid.String(), observe.LitString), fact("what", what, observe.LitString)}
}

// openSSHKeyType reads the key type of an "OPENSSH PRIVATE KEY" block, which is
// not DER: magic, cipher, KDF, KDF options, number of keys, public key.
func openSSHKeyType(data []byte) string {
	rest, ok := bytes.CutPrefix(data, []byte("openssh-key-v1\x00"))
	next := func() []byte {
		if !ok || len(rest) < 4 {
			ok = false
			return nil
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			ok = false
			return nil
		}
		s := rest[4 : 4+n]
		rest = rest[4+n:]
		return s
	}
	next()
	next()
	next()
	if !ok || len(rest) < 4 {
		return ""
	}
	rest = rest[4:]
	rest = next()
	return string(next())
}

// legacyEncrypted reads a traditional encrypted PEM block (RFC 1421/1423):
// "Proc-Type: 4,ENCRYPTED" and "DEK-Info: <cipher>,<iv>". The cipher name is
// stated in the header, so it is a fact; it is passed on whole and resolved
// against the knowledge base by the scanner. The key type is inside the
// encryption and the label is not proof of it, so none is reported.
func legacyEncrypted(label, dek string) []observe.Arg {
	name, _, _ := strings.Cut(dek, ",")
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	return []observe.Arg{fact("what", "legacy encrypted private key", observe.LitString), fact("cipher", observe.Sanitize(name), observe.LitString), fact("label", observe.Sanitize(label), observe.LitString)}
}

func ecdhFacts(c ecdh.Curve) []observe.Arg {
	if c == ecdh.X25519() {
		return []observe.Arg{fact("key_type", "X25519", observe.LitString)}
	}
	return []observe.Arg{fact("key_type", "ECDH", observe.LitString)}
}

func parseDER(der []byte) []observe.Arg {
	if csr, err := x509.ParseCertificateRequest(der); err == nil {
		return append(keyFacts(csr.PublicKey), signed(der)...)
	}
	if _, err := x509.ParseRevocationList(der); err == nil {
		return append([]observe.Arg{fact("kind", "crl", observe.LitString)}, signed(der)...)
	}
	if cert, err := x509.ParseCertificate(der); err == nil {
		a := keyFacts(cert.PublicKey)
		a = append(a, fact("signature_algorithm", cert.SignatureAlgorithm.String(), observe.LitString), fact("not_before", cert.NotBefore.UTC().Format(time.RFC3339), observe.LitString), fact("not_after", cert.NotAfter.UTC().Format(time.RFC3339), observe.LitString))
		a = append(a, signed(der)...)
		return a
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return keyFacts(k)
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return keyFacts(k)
	}
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return keyFacts(k)
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		return keyFacts(k)
	}
	if k, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return keyFacts(k)
	}
	// A key in an algorithm the standard library does not know stays unknown,
	// with its identifier. Other DER (parameters, messages) is not a key.
	return unparsedKey(der)
}

func (Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	li := lines.NewLineIndex(f.Content)
	data := f.Content
	offset := 0
	var out []observe.Observation
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		block, rest := stdpem.Decode(data)
		if block == nil {
			break
		}
		idx := strings.Index(string(data), "-----BEGIN ")
		if idx < 0 {
			idx = 0
		}
		var facts []observe.Arg
		if dek := block.Headers["DEK-Info"]; dek != "" {
			facts = legacyEncrypted(block.Type, dek)
		} else if block.Type == "OPENSSH PRIVATE KEY" {
			if t := openSSHKeyType(block.Bytes); t != "" {
				facts = []observe.Arg{fact("key_type", observe.Sanitize(t), observe.LitString)}
			}
		} else if !strings.HasSuffix(block.Type, "PARAMETERS") {
			facts = parseDER(block.Bytes)
		}
		if len(facts) > 0 {
			line, col := li.Position(offset + idx)
			o := f.New(observe.KindPEM, line, col)
			o.Symbol = observe.Sanitize(block.Type)
			o.Args = facts
			o.Raw = "PEM block"
			out = append(out, o)
		}
		used := len(data) - len(rest)
		if used <= 0 {
			break
		}
		offset += used
		data = rest
	}
	// A standalone DER file has no textual boundary.
	if len(out) == 0 && !strings.Contains(string(f.Content), "-----BEGIN ") {
		if facts := parseDER(f.Content); len(facts) > 0 {
			o := f.New(observe.KindPEM, 1, 1)
			o.Symbol = "DER"
			o.Args = facts
			out = append(out, o)
		}
	}
	observe.Sort(out)
	return out, nil
}
