package core_test

import (
	"context"
	"slices"
	"testing"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func batch2Scan(t *testing.T, files map[string]string) []finding.Finding {
	t.Helper()
	res, err := scan.Run(context.Background(), resolveTree(t, files), resolveKB(t), scan.DefaultReaders(), scan.Options{
		Walk: walk.Options{Git: walk.GitOff},
	})
	if err != nil {
		t.Fatal(err)
	}
	advise.Apply(resolveKB(t), res.Document.Findings, advise.Options{
		Profile: "nist",
		AsOf:    fixesAsOf,
	})
	return res.Document.Findings
}

func TestBatch2FixesPositiveAndNegative(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		files map[string]string
		check func(t *testing.T, fs []finding.Finding)
	}{
		{
			name: "rust_openssl_ciphers_positive_and_negative",
			files: map[string]string{
				"a.rs": `use openssl::symm::Cipher;
fn weak() {
    let _ = Cipher::des_ecb();
    let _ = Cipher::rc4();
    let _ = Cipher::aes_128_ecb();
}
fn ok() {
    let _ = Cipher::aes_256_gcm();
    let _ = my::Cipher::des_ecb();
}
`,
			},
			check: func(t *testing.T, fs []finding.Finding) {
				has := func(alg, mode string) bool {
					return slices.ContainsFunc(fs, func(f finding.Finding) bool {
						return f.Algorithm == alg && (mode == "" || f.Mode == mode)
					})
				}
				if !has("DES", "ECB") || !has("RC4", "") || !has("AES", "ECB") || !has("AES", "GCM") {
					t.Errorf("missing expected cipher findings in %+v", fs)
				}
				if got := scan.FailOn(fs, scan.FailWeak); got != 3 {
					t.Errorf("FailWeak = %d, want 3 (DES, RC4, AES-ECB): %+v", got, fs)
				}
			},
		},
		{
			name: "php_openssl_pkey_new_rsa_ec_and_unknown",
			files: map[string]string{
				"rsa.php": "<?php\nopenssl_pkey_new([\"private_key_bits\" => 2048, \"private_key_type\" => OPENSSL_KEYTYPE_RSA]);\n",
				"ec.php":  "<?php\nopenssl_pkey_new([\"private_key_type\" => OPENSSL_KEYTYPE_EC]);\n",
				"unk.php": "<?php\nopenssl_pkey_new([\"private_key_bits\" => 2048]);\nopenssl_pkey_new($opts);\n",
			},
			check: func(t *testing.T, fs []finding.Finding) {
				var rsa, ec, unk int
				for _, f := range fs {
					switch f.File {
					case "rsa.php":
						if f.Algorithm == "RSA" && f.KeyBits == 2048 {
							rsa++
						}
					case "ec.php":
						if f.Algorithm == "RSA" {
							t.Errorf("ec.php claimed as RSA: %+v", f)
						}
						if f.Algorithm == "ECC" {
							ec++
						}
					case "unk.php":
						if f.Algorithm == "RSA" {
							t.Errorf("unk.php claimed as RSA: %+v", f)
						}
						if f.Status == finding.StatusUnknown {
							unk++
						}
					}
				}
				if rsa != 1 || ec != 1 || unk != 2 {
					t.Errorf("counts rsa=%d ec=%d unk=%d, want 1, 1, 2; all=%+v", rsa, ec, unk, fs)
				}
			},
		},
		{
			name: "php_curl_tls_verification_positive_and_negative",
			files: map[string]string{
				"bad.php": `<?php
curl_setopt($c, CURLOPT_SSL_VERIFYPEER, false);
curl_setopt($c, CURLOPT_SSL_VERIFYHOST, 0);
curl_setopt_array($c, [CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0]);
`,
				"ok.php": `<?php
curl_setopt($c, CURLOPT_SSL_VERIFYPEER, true);
curl_setopt($c, CURLOPT_SSL_VERIFYHOST, 2);
curl_setopt_array($c, [CURLOPT_SSL_VERIFYPEER => true, CURLOPT_SSL_VERIFYHOST => 2]);
`,
			},
			check: func(t *testing.T, fs []finding.Finding) {
				var bad, ok int
				for _, f := range fs {
					if !slices.Contains(f.Flags, "insecure-config") {
						continue
					}
					switch f.File {
					case "bad.php":
						bad++
					case "ok.php":
						ok++
					}
				}
				if bad < 3 || ok != 0 {
					t.Errorf("insecure-config counts bad=%d ok=%d, want >=3 and 0; all=%+v", bad, ok, fs)
				}
			},
		},
		{
			name: "ruby_tls_verification_positive_and_negative",
			files: map[string]string{
				"bad.rb": "require \"net/http\"\nhttp.verify_mode = OpenSSL::SSL::VERIFY_NONE\nNet::HTTP.start(h, p, use_ssl: true, verify_mode: OpenSSL::SSL::VERIFY_NONE)\n",
				"ok.rb":  "require \"net/http\"\nhttp.verify_mode = OpenSSL::SSL::VERIFY_PEER\n",
			},
			check: func(t *testing.T, fs []finding.Finding) {
				var bad, ok int
				for _, f := range fs {
					if !slices.Contains(f.Flags, "insecure-config") {
						continue
					}
					switch f.File {
					case "bad.rb":
						bad++
					case "ok.rb":
						ok++
					}
				}
				if bad != 2 || ok != 0 {
					t.Errorf("insecure-config counts bad=%d ok=%d, want 2 and 0; all=%+v", bad, ok, fs)
				}
			},
		},
		{
			name: "kotlin_hostname_verifier_positive_and_negative",
			files: map[string]string{
				"Bad.kt": `import javax.net.ssl.HttpsURLConnection
fun f() {
    HttpsURLConnection.setDefaultHostnameVerifier { _, _ -> true }
}
`,
				"Ok.kt": `import javax.net.ssl.HttpsURLConnection
fun f() {
    HttpsURLConnection.setDefaultHostnameVerifier { host, _ -> host == "example.com" }
}
`,
			},
			check: func(t *testing.T, fs []finding.Finding) {
				var bad, ok int
				for _, f := range fs {
					if !slices.Contains(f.Flags, "insecure-config") {
						continue
					}
					switch f.File {
					case "Bad.kt":
						bad++
					case "Ok.kt":
						ok++
					}
				}
				if bad != 1 || ok != 0 {
					t.Errorf("insecure-config counts bad=%d ok=%d, want 1 and 0; all=%+v", bad, ok, fs)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tc.check(t, batch2Scan(t, tc.files))
		})
	}
}
