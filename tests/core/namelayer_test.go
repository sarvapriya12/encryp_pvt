package core_test

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"testing"

	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// nameMentions scans one file and returns the sorted "line:algorithm" of every
// mention.name finding, plus the number of findings of other rules.
func nameMentions(t *testing.T, file, src string, mentions bool) ([]string, int) {
	t.Helper()
	res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{file: src}), resolveKB(t), scan.DefaultReaders(),
		scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true, Mentions: mentions})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	other := 0
	for _, f := range res.Document.Findings {
		if f.Rule == "mention.name" {
			if f.Evidence != "mentioned" || f.Confidence != "low" {
				t.Errorf("name mention must be mentioned/low, got %s/%s", f.Evidence, f.Confidence)
			}
			got = append(got, fmt.Sprintf("%d:%s", f.Line, f.Algorithm))
		} else {
			other++
		}
	}
	sort.Strings(got)
	return got, other
}

func TestNameLayer(t *testing.T) {
	for _, tc := range []struct {
		name, file, src string
		want            []string
	}{
		{"enum-constant", "a.go", "package x\nconst Ciphersuite_AES_128_GCM_SHA256 = 1\n", []string{"2:SHA-256", "2:TLS_RSA_WITH_AES_128_GCM_SHA256"}},
		{"tls-version-word-ignored", "a.go", "package x\nvar v = TLSVersion_TLS_VERSION_1_3\n", []string{"2:TLS-1.3"}},
		{"whole-run-not-substring", "a.go", "package x\nvar v = sha512_256\n", []string{"2:SHA-512/256"}},
		{"camel-case", "a.go", "package x\nvar v = Sha3_256\n", []string{"2:SHA3-256"}},
		{"python-class-attribute", "a.py", "class A:\n    h = hashes.SHA256\n", []string{"2:SHA-256"}},
		{"shell-checksum-command", "a.sh", "h=$(gsha256sum \"$T\")\n", []string{"1:SHA-256"}},
		{"string-token", "a.py", "H = {\"X-Checksum-Sha1\": v}\n", []string{"1:SHA-1"}},
		{"stop-words-silent", "a.py", "none = None\nkey = hash(format)\nmode = version\n", nil},
		{"go-comment-silent", "a.go", "package x\n// SHA256 and AES_128_GCM here\n/* MD5 */\nvar a = 1\n", nil},
		{"python-comment-silent", "a.py", "# SHA256 here\nx = 1\n", nil},
		{"shell-comment-silent", "a.sh", "# md5 here\necho hi\n", nil},
		{"lone-letter-receiver-silent", "a.go", "package x\nfunc f(s *S) { s.rand.destroy() }\n", nil},
		{"lone-letter-beside-digit", "a.go", "package x\nvar c = P_256\n", []string{"2:P-256"}},
		{"css-class-not-md5", "a.js", "const c = 'col-md-5 col-sm-4';\n", nil},
		{"short-name-in-one-piece", "a.go", "package x\nvar md5Sum = 1\n", []string{"2:MD5"}},
		{"blob-silent", "a.js", "const i = 'iVBORw0KGgoAAAANSUhEUgAAAWQAAAFhCAYAAABH1tCTAAAgAElEQVR4Xu2de68ty3Xo';\n", nil},
		{"get-random-word-silent", "a.ts", "const id = getRandomId();\n", nil},
		{"long-enum-name-still-matches", "a.go", "package x\nvar w = s2av2pb.SignatureAlgorithm_S2A_SSL_SIGN_ECDSA_SECP256R1_SHA256\n", []string{"2:ECDSA", "2:P-256", "2:SHA-256"}},
		{"acronym-in-camel-case", "a.py", "n = RSAPublicNumbers(e, n)\n", []string{"1:RSA"}},
		{"acronym-in-string", "a.py", "L = b\"RSA PRIVATE KEY\"\n", []string{"1:RSA"}},
		{"acronym-lowercase-silent", "a.py", "rsa = des = aes = 1\n", nil},
		{"git-sha-silent", "a.py", "commit SHA = x\n", nil},
		{"hex-constant-silent", "a.go", "package x\nvar a = 0x8CBC\nvar b = 0x1EC\n", nil},
		{"hex-dump-silent", "a.py", "8C D9 45 A3 97 DD EC 54 1F 1C E4 1A\n", nil},
		{"hex-looking-name-still-matches", "a.go", "package x\nvar k = ed25519.GenerateKey\n", []string{"2:Ed25519"}},
		{"ordinary-code-silent", "a.go", "package x\nfunc add(a, b int) int { return a + b }\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := nameMentions(t, tc.file, tc.src, true)
			want := append([]string(nil), tc.want...)
			sort.Strings(want)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Fatalf("got %v want %v", got, want)
			}
		})
	}
}

func TestNameLayerOffByDefaultAndDeduped(t *testing.T) {
	src := "import hashlib\nd = hashlib.sha256(b'x')\nh = hashes.SHA256\n"
	off, otherOff := nameMentions(t, "a.py", src, false)
	if len(off) != 0 {
		t.Fatalf("name layer must be off without --mentions, got %v", off)
	}
	on, otherOn := nameMentions(t, "a.py", src, true)
	if otherOn < otherOff {
		t.Fatalf("name layer removed findings: %d -> %d", otherOff, otherOn)
	}
	for _, m := range on {
		if strings.HasPrefix(m, "2:") {
			t.Fatalf("line 2 already has a finding for SHA-256, got a duplicate mention %v", on)
		}
	}
	if len(on) != 1 || on[0] != "3:SHA-256" {
		t.Fatalf("want one mention on line 3, got %v", on)
	}
}

func TestNameLayerPerFileCap(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 60; i++ {
		fmt.Fprintf(&b, "v%d = hashes.SHA256\n", i)
	}
	got, _ := nameMentions(t, "a.py", b.String(), true)
	if len(got) != 25 {
		t.Fatalf("want the per-entity cap of 25 mentions, got %d", len(got))
	}
}

func TestNameLayerWeakPositions(t *testing.T) {
	for _, tc := range []struct {
		name, file, src string
		weak            bool
	}{
		{"value", "a.py", "h = hashes.SHA256\n", false},
		{"argument-string", "a.py", "f(\"hmac-sha256-counter\")\n", false},
		{"enum-constant", "a.go", "package x\nconst KeyAlgoECDSA256 = 1\n", false},
		{"header-guard", "a.h", "#ifndef ED448_H\n", true},
		{"define", "a.c", "#define DHGEX1 \"diffie-hellman-group-exchange-sha1\"\n", true},
		{"include-stays-strong", "a.c", "#include <openssl/md5.h>\n", false},
		{"test-name", "a.go", "package x\nfunc TestSha256Sum(t *testing.T) {}\n", true},
		{"message-sentence", "a.go", "package x\nvar e = errors.New(\"unsupported ECDSA key size\")\n", true},
		{"mostly-other-words", "a.go", "package x\nvar x = flagAuditNonHmacRequestPaths\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{tc.file: tc.src}), resolveKB(t), scan.DefaultReaders(),
				scan.Options{Walk: walk.Options{Git: walk.GitOff}, NoSignals: true, Mentions: true})
			if err != nil {
				t.Fatal(err)
			}
			seen := false
			for _, f := range res.Document.Findings {
				if f.Rule != "mention.name" {
					continue
				}
				seen = true
				if got := f.TriageReason == "mention-weak-position"; got != tc.weak {
					t.Fatalf("weak=%v want %v (%s)", got, tc.weak, f.Detail)
				}
				if f.Triage != "background" {
					t.Fatalf("mentions stay background, got %q", f.Triage)
				}
			}
			if !seen {
				t.Fatal("no mention.name finding")
			}
		})
	}
}
