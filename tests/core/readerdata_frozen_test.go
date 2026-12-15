package core_test

import (
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
)

var frozenDigestFlags = map[string]bool{
	"md2": true, "md4": true, "md5": true, "sha1": true, "sha224": true, "sha256": true, "sha384": true, "sha512": true,
	"sha512-224": true, "sha512-256": true, "sha3-224": true, "sha3-256": true, "sha3-384": true, "sha3-512": true,
	"shake128": true, "shake256": true, "ripemd160": true, "rmd160": true, "sm3": true, "blake2b512": true, "blake2s256": true,
	"mdc2": true, "whirlpool": true,
}

func frozenIsCipher(s string) bool {
	switch s {
	case "des", "des3", "desx", "rc2", "rc4", "rc5", "bf", "blowfish", "cast", "cast5", "idea", "seed":
		return true
	}
	for _, p := range []string{"aes-", "aes128", "aes192", "aes256", "des-", "desx-", "rc2-", "rc4-", "rc5-", "bf-", "cast5-",
		"idea-", "seed-", "sm4-", "camellia", "aria", "chacha20"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

var frozenProtocolFlags = map[string]string{
	"-ssl2": "SSLv2", "-ssl3": "SSLv3", "-tls1": "TLSv1", "-tls1_1": "TLSv1.1", "-tls1_2": "TLSv1.2", "-tls1_3": "TLSv1.3",
	"-dtls1": "DTLSv1", "-dtls1_2": "DTLSv1.2",
}

func frozenListKind(key string) string {
	words := map[string]bool{}
	k := strings.ToLower(key)
	for _, w := range strings.FieldsFunc(k, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		words[w] = true
	}
	ssh := words["ssh"] || words["sshd"]
	switch {
	case words["kex"] || words["kexalgorithms"]:
		return "ssh-kex"
	case ssh && (words["macs"] || words["mac"]):
		return "ssh-macs"
	case ssh && (words["ciphers"] || words["cipher"]):
		return "ssh-ciphers"
	case words["hostkeyalgorithms"] || ssh && words["host"] && words["key"] && words["algorithms"]:
		return "ssh-hostkeys"
	case words["ciphers"] || words["ciphersuites"] || words["cipher"] && words["suites"]:
		return "tls-ciphers"
	}
	return ""
}

func TestReaderdataMatchesFrozen(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatalf("knowledge.Load: %v", err)
	}
	rd := kb.ReaderData()

	digestProbes := []string{
		"md2", "md4", "md5", "sha1", "sha224", "sha256", "sha384", "sha512",
		"sha512-224", "sha512-256", "sha3-224", "sha3-256", "sha3-384", "sha3-512",
		"shake128", "shake256", "ripemd160", "rmd160", "sm3", "blake2b512", "blake2s256",
		"mdc2", "whirlpool",
		"sha", "md5sum", "aes-256-cbc", "",
	}
	for _, s := range digestProbes {
		if got, want := rd.IsDigest(s), frozenDigestFlags[s]; got != want {
			t.Errorf("IsDigest(%q) = %v, want %v", s, got, want)
		}
	}

	cipherProbes := []string{
		"des", "des3", "desx", "rc2", "rc4", "rc5", "bf", "blowfish", "cast", "cast5", "idea", "seed",
		"aes-256-gcm", "aes128-wrap", "aes192", "aes256", "des-ede3-cbc", "desx-cbc",
		"rc2-40-cbc", "rc4-40", "rc5-cbc", "bf-cbc", "cast5-cbc", "idea-cbc", "seed-cbc",
		"sm4-cbc", "camellia-128-cbc", "aria-128-gcm", "chacha20-poly1305",
		"aes", "des3x", "rc", "chacha", "sha256", "",
	}
	for _, s := range cipherProbes {
		if got, want := rd.IsCipher(s), frozenIsCipher(s); got != want {
			t.Errorf("IsCipher(%q) = %v, want %v", s, got, want)
		}
	}

	protocolProbes := []string{
		"-ssl2", "-ssl3", "-tls1", "-tls1_1", "-tls1_2", "-tls1_3", "-dtls1", "-dtls1_2",
		"-tls1_4", "-ssl", "",
	}
	for _, s := range protocolProbes {
		got, gotOK := rd.Protocol(s)
		want, wantOK := frozenProtocolFlags[s]
		if got != want || gotOK != wantOK {
			t.Errorf("Protocol(%q) = (%q, %v), want (%q, %v)", s, got, gotOK, want, wantOK)
		}
	}

	keyProbes := []string{
		"ssh_ciphers_66_default",
		"sshd_kex",
		"tls_cipher_suites",
		"ssh_host_key_algorithms",
		"host_key_algorithms",
		"hostkeyalgorithms",
		"ciphers",
		"ciphersuites",
		"ssh_macs",
		"sshd.mac",
		"kexalgorithms",
		"tls.cipher.suites",
		"ssh_kex_ciphers",
		"random_key",
		"",
	}
	for _, k := range keyProbes {
		if got, want := rd.ListKind(k), frozenListKind(k); got != want {
			t.Errorf("ListKind(%q) = %q, want %q", k, got, want)
		}
	}
}
