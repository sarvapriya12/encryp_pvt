package datasync

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// SSH signatures (the "SSHSIG" format of OpenSSH, PROTOCOL.sshsig) over any
// file, made and checked with the standard library only. The point of the
// format is that `ssh-keygen -Y verify` is installed (or installable with the
// operating system) on macOS, Windows 10+ and most Linux, so an installer
// written in plain sh or PowerShell can check a signature without a download.
//
// An Ed25519 key signs; the namespace keeps a signature made for one purpose
// from being accepted for another. Products that share this code use their own
// namespace.

// ReleaseNamespace is the namespace of the signature over a release's
// SHA256SUMS file. The installers carry the same word (SIGN_NAMESPACE); another
// product that reuses this code picks its own.
const ReleaseNamespace = "encrypp-release"

const (
	sshsigLineWidth = 70 // characters per line of the armoured signature, as ssh-keygen writes it
	sshsigMagic     = "SSHSIG"
	sshKeyType      = "ssh-ed25519"
	sshsigHashAlg   = "sha512"
)

func sshString(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

// sshReadString reads one length-prefixed field and returns it and the rest.
func sshReadString(b []byte) (field, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

func sshPublicBlob(pub ed25519.PublicKey) []byte {
	return append(sshString([]byte(sshKeyType)), sshString(pub)...)
}

// AuthorizedKey is the one-line public key ("ssh-ed25519 AAAA...") that
// OpenSSH tools and allowed-signers files use.
func AuthorizedKey(pub ed25519.PublicKey) string {
	return sshKeyType + " " + base64.StdEncoding.EncodeToString(sshPublicBlob(pub))
}

// Fingerprint is the value `ssh-keygen -l` prints for the key ("SHA256:...").
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(sshPublicBlob(pub))
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// AllowedSigners renders the allowed-signers lines an installer hands to
// `ssh-keygen -Y verify`: one line per key, restricted to the namespace.
func AllowedSigners(namespace string, keys []ed25519.PublicKey) string {
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(namespace + ` namespaces="` + namespace + `" ` + AuthorizedKey(k) + "\n")
	}
	return b.String()
}

func sshsigSignedData(namespace string, hashAlg string, digest []byte) []byte {
	var b bytes.Buffer
	b.WriteString(sshsigMagic)
	b.Write(sshString([]byte(namespace)))
	b.Write(sshString(nil)) // reserved
	b.Write(sshString([]byte(hashAlg)))
	b.Write(sshString(digest))
	return b.Bytes()
}

// SumsFile and SumsSigFile are the checksum list of a release folder and its
// signature. Any release kind (app, data, a plain folder of files) can carry them.
const (
	SumsFile    = "SHA256SUMS"
	SumsSigFile = "SHA256SUMS.sig"
)

// SignSums signs dir/SHA256SUMS and writes dir/SHA256SUMS.sig.
func SignSums(dir, namespace string, key ed25519.PrivateKey) error {
	sums, err := os.ReadFile(filepath.Join(dir, SumsFile))
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, SumsSigFile), SignSSH(namespace, sums, key), 0o644)
}

// VerifySums checks that dir/SHA256SUMS.sig is a signature over dir/SHA256SUMS
// by one of the keys. A missing signature file is an error.
func VerifySums(dir, namespace string, keys []ed25519.PublicKey) error {
	sums, err := os.ReadFile(filepath.Join(dir, SumsFile))
	if err != nil {
		return err
	}
	sig, err := os.ReadFile(filepath.Join(dir, SumsSigFile))
	if err != nil {
		return errors.New(SumsSigFile + " is missing: the checksum list is not signed")
	}
	if err := VerifySSH(namespace, sums, sig, keys); err != nil {
		return errors.New(SumsSigFile + " does not match " + SumsFile + ": " + err.Error())
	}
	return nil
}

// SignSSH signs msg and returns the armoured signature
// ("-----BEGIN SSH SIGNATURE-----" ...), the content of a .sig file.
func SignSSH(namespace string, msg []byte, key ed25519.PrivateKey) []byte {
	digest := sha512.Sum512(msg)
	sig := ed25519.Sign(key, sshsigSignedData(namespace, sshsigHashAlg, digest[:]))
	var blob bytes.Buffer
	blob.WriteString(sshsigMagic)
	binary.Write(&blob, binary.BigEndian, uint32(1))
	blob.Write(sshString(sshPublicBlob(key.Public().(ed25519.PublicKey))))
	blob.Write(sshString([]byte(namespace)))
	blob.Write(sshString(nil))
	blob.Write(sshString([]byte(sshsigHashAlg)))
	blob.Write(sshString(append(sshString([]byte(sshKeyType)), sshString(sig)...)))

	enc := base64.StdEncoding.EncodeToString(blob.Bytes())
	var out strings.Builder
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(enc) > sshsigLineWidth {
		out.WriteString(enc[:sshsigLineWidth] + "\n")
		enc = enc[sshsigLineWidth:]
	}
	out.WriteString(enc + "\n-----END SSH SIGNATURE-----\n")
	return []byte(out.String())
}

// VerifySSH checks an armoured signature over msg: it must be in the given
// namespace and made by one of the keys. It returns nil only then.
func VerifySSH(namespace string, msg, armoured []byte, keys []ed25519.PublicKey) error {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(string(armoured), "\r\n", "\n")), "\n")
	if len(lines) < 3 || lines[0] != "-----BEGIN SSH SIGNATURE-----" || lines[len(lines)-1] != "-----END SSH SIGNATURE-----" {
		return errors.New("not an SSH signature")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Join(lines[1:len(lines)-1], ""))
	if err != nil {
		return errors.New("the SSH signature is not valid base64")
	}
	if len(raw) < len(sshsigMagic)+4 || string(raw[:len(sshsigMagic)]) != sshsigMagic {
		return errors.New("not an SSH signature (bad magic)")
	}
	raw = raw[len(sshsigMagic):]
	if binary.BigEndian.Uint32(raw) != 1 {
		return errors.New("unsupported SSH signature version")
	}
	raw = raw[4:]
	var pubBlob, ns, reserved, alg, sigBlob []byte
	var ok bool
	for _, f := range []*[]byte{&pubBlob, &ns, &reserved, &alg, &sigBlob} {
		if *f, raw, ok = sshReadString(raw); !ok {
			return errors.New("the SSH signature is truncated")
		}
	}
	if len(raw) != 0 {
		return errors.New("the SSH signature has trailing data")
	}
	if string(ns) != namespace {
		return errors.New("the signature was made for a different purpose (namespace does not match)")
	}
	var digest []byte
	switch string(alg) {
	case "sha512":
		d := sha512.Sum512(msg)
		digest = d[:]
	case "sha256":
		d := sha256.Sum256(msg)
		digest = d[:]
	default:
		return errors.New("unsupported hash in the SSH signature")
	}
	kt, rest, ok := sshReadString(pubBlob)
	kb, rest, ok2 := sshReadString(rest)
	if !ok || !ok2 || len(rest) != 0 || string(kt) != sshKeyType || len(kb) != ed25519.PublicKeySize {
		return errors.New("the signing key is not an Ed25519 key")
	}
	trusted := false
	for _, k := range keys {
		if bytes.Equal(k, kb) {
			trusted = true
			break
		}
	}
	if !trusted {
		return errors.New("the signature was made by a key that is not trusted")
	}
	st, rest, ok := sshReadString(sigBlob)
	sg, rest2, ok2 := sshReadString(rest)
	if !ok || !ok2 || len(rest2) != 0 || string(st) != sshKeyType || len(sg) != ed25519.SignatureSize {
		return errors.New("the SSH signature body is malformed")
	}
	if !ed25519.Verify(ed25519.PublicKey(kb), sshsigSignedData(namespace, string(alg), digest), sg) {
		return errors.New("the signature does not match the data")
	}
	return nil
}
