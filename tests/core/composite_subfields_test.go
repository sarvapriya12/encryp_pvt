package core_test

import (
	"fmt"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

func TestCompositeNamesKeepSubFields(t *testing.T) {
	t.Parallel()

	javaFile := func(xform string) map[string]string {
		return map[string]string{
			"T.java": fmt.Sprintf("import javax.crypto.Cipher;\nclass T { void f() throws Exception { Cipher.getInstance(%q); } }\n", xform),
		}
	}
	sshFile := func(cipher string) map[string]string {
		return map[string]string{
			"sshd_config": fmt.Sprintf("Ciphers %s\n", cipher),
		}
	}
	pemFile := func(cipher string) map[string]string {
		return map[string]string{
			"key.pem": fmt.Sprintf("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: %s,7487BB8910A3741B\n\nAAAA\n-----END RSA PRIVATE KEY-----\n", cipher),
		}
	}

	cases := []struct {
		name    string
		files   map[string]string
		file    string
		line    int
		status  string
		alg     string
		mode    string
		keyBits int
		hash    string
		padding string
		conf    string
	}{
		// 15 P4 probe cases (extra_or_missing_metadata_bits_mode_pad)
		{
			name: "jca_rsa_ecb_pkcs1", files: javaFile("RSA/ECB/PKCS1Padding"), file: "T.java", line: 2,
			status: finding.StatusResolved, alg: "RSA", mode: "ECB", padding: "RSAES-PKCS1-v1_5", conf: "high",
		},
		{
			name: "jca_rsa_ecb_oaep", files: javaFile("RSA/ECB/OAEPPadding"), file: "T.java", line: 2,
			status: finding.StatusResolved, alg: "RSA", mode: "ECB", padding: "RSAES-OAEP", conf: "high",
		},
		{
			name: "jca_rsa_ecb_oaep_sha1", files: javaFile("RSA/ECB/OAEPWithSHA-1AndMGF1Padding"), file: "T.java", line: 2,
			status: finding.StatusResolved, alg: "RSA", mode: "ECB", hash: "SHA-1", padding: "RSAES-OAEP", conf: "high",
		},
		{
			name: "jca_rsa_ecb_oaep_sha256", files: javaFile("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"), file: "T.java", line: 2,
			status: finding.StatusResolved, alg: "RSA", mode: "ECB", hash: "SHA-256", padding: "RSAES-OAEP", conf: "high",
		},
		{
			name: "jca_aes_kw_nopadding", files: javaFile("AES/KW/NoPadding"), file: "T.java", line: 2,
			status: finding.StatusResolved, alg: "AES", mode: "KW", conf: "high",
		},
		{
			name: "ssh_3des_cbc", files: sshFile("3des-cbc"), file: "sshd_config", line: 1,
			status: finding.StatusResolved, alg: "3DES", mode: "CBC", conf: "high",
		},
		{
			name: "ssh_blowfish_cbc", files: sshFile("blowfish-cbc"), file: "sshd_config", line: 1,
			status: finding.StatusResolved, alg: "Blowfish", mode: "CBC", conf: "high",
		},
		{
			name: "pem_aes_128_cbc", files: pemFile("AES-128-CBC"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "AES", mode: "CBC", keyBits: 128, conf: "high",
		},
		{
			name: "pem_aes_192_cbc", files: pemFile("AES-192-CBC"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "AES", mode: "CBC", keyBits: 192, conf: "high",
		},
		{
			name: "pem_aes_256_cbc", files: pemFile("AES-256-CBC"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "AES", mode: "CBC", keyBits: 256, conf: "high",
		},
		{
			name: "pem_aes_128_cfb", files: pemFile("AES-128-CFB"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "AES", mode: "CFB", keyBits: 128, conf: "high",
		},
		{
			name: "pem_aes_256_ofb", files: pemFile("AES-256-OFB"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "AES", mode: "OFB", keyBits: 256, conf: "high",
		},
		{
			name: "pem_aes_128_ecb", files: pemFile("AES-128-ECB"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "AES", mode: "ECB", keyBits: 128, conf: "high",
		},
		{
			name: "pem_camellia_128_cbc", files: pemFile("CAMELLIA-128-CBC"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "Camellia", mode: "CBC", keyBits: 128, conf: "high",
		},
		{
			name: "pem_camellia_256_cbc", files: pemFile("CAMELLIA-256-CBC"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "Camellia", mode: "CBC", keyBits: 256, conf: "high",
		},

		// Consistency and regression controls
		{
			name: "jca_rsa_ecb_oaep_sha384", files: javaFile("RSA/ECB/OAEPWithSHA-384AndMGF1Padding"), file: "T.java", line: 2,
			status: finding.StatusResolved, alg: "RSA", mode: "ECB", hash: "SHA-384", padding: "RSAES-OAEP", conf: "high",
		},
		{
			name: "jca_aes_cfb8_high_conf", files: javaFile("AES/CFB8/NoPadding"), file: "T.java", line: 2,
			status: finding.StatusResolved, alg: "AES", mode: "CFB", conf: "high",
		},
		{
			name: "pem_des_cbc", files: pemFile("DES-CBC"), file: "key.pem", line: 1,
			status: finding.StatusResolved, alg: "DES", mode: "CBC", conf: "high",
		},

		// Negative cases stay unknown
		{
			name: "pem_not_a_cipher_cbc", files: pemFile("NOT-A-CIPHER-CBC"), file: "key.pem", line: 1,
			status: finding.StatusUnknown, conf: "low",
		},
		{
			name: "ssh_not_a_cipher_cbc", files: sshFile("NOT-A-CIPHER-CBC"), file: "sshd_config", line: 1,
			status: finding.StatusUnknown, conf: "low",
		},
		{
			name: "jca_not_a_cipher_cbc", files: javaFile("NOT-A-CIPHER/CBC/PKCS5Padding"), file: "T.java", line: 2,
			status: finding.StatusUnknown, conf: "low",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := resolveScan(t, resolveTree(t, tc.files), scan.Options{NoSignals: true})
			var matches []finding.Finding
			for _, f := range resolveAt(res, tc.file, tc.line) {
				if f.Kind == finding.KindOperation {
					matches = append(matches, f)
				}
			}
			if len(matches) != 1 {
				t.Fatalf("got %d findings at %s:%d, want 1: %+v", len(matches), tc.file, tc.line, matches)
			}
			f := matches[0]
			if f.Status != tc.status || f.Algorithm != tc.alg || f.Mode != tc.mode ||
				f.KeyBits != tc.keyBits || f.Hash != tc.hash || f.Padding != tc.padding || f.Confidence != tc.conf {
				t.Errorf("got status=%q alg=%q mode=%q key_bits=%d hash=%q padding=%q conf=%q\nwant status=%q alg=%q mode=%q key_bits=%d hash=%q padding=%q conf=%q\nfull=%+v",
					f.Status, f.Algorithm, f.Mode, f.KeyBits, f.Hash, f.Padding, f.Confidence,
					tc.status, tc.alg, tc.mode, tc.keyBits, tc.hash, tc.padding, tc.conf, f)
			}
		})
	}
}
