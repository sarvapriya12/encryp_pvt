package core_test

import (
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

func TestGoLibraryConstantUsedAsAValue(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n",
		"a.go": `package app

import "crypto"

type method struct {
	name string
	hash crypto.Hash
}

var hs256 = &method{"HS256", crypto.SHA256}
`,
	})
	f := resolveOne(t, resolveScan(t, dir, scan.Options{}), "a.go", 10)
	if f.Algorithm != "SHA-256" || f.Evidence != "mentioned" {
		t.Fatalf("got %+v, want SHA-256 at evidence level mentioned", f)
	}
}

func TestJavaNamePassedToAConstructor(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, src string
		want      int
	}{
		{"own constructor", `import java.security.Key;
class A {
    Object f() {
        return new Signer("RS256", "SHA256withRSA");
    }
}
`, 2}, // the signature algorithm and its hash
		{"no crypto import", `class A {
    Object f() {
        return new Signer("RS256", "SHA256withRSA");
    }
}
`, 0},
		{"exception message", `import java.security.Key;
class A {
    Object f() {
        return new IllegalStateException("SHA256withRSA");
    }
}
`, 0},
		{"part of a longer string", `import java.security.Key;
class A {
    Object f() {
        return new Signer("needs SHA256withRSA");
    }
}
`, 0},
		{"ordinary method call", `import java.security.Key;
class A {
    void f(Log log) {
        log.info("SHA256withRSA");
    }
}
`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := resolveTree(t, map[string]string{"A.java": tc.src})
			var got []finding.Finding
			for _, f := range resolveScan(t, dir, scan.Options{}).Document.Findings {
				if strings.HasPrefix(f.Rule, "java-name-") {
					got = append(got, f)
				}
			}
			if len(got) != tc.want {
				t.Fatalf("%d name findings, want %d: %+v", len(got), tc.want, got)
			}
		})
	}
}

func TestUnreadableWrappedCallIsReportedOnceAtTheCall(t *testing.T) {
	t.Parallel()
	src := `import java.security.Signature;
class Helper {
    Signature make(String algorithm) throws Exception {
        return Signature.getInstance(algorithm);
    }
    void one(String a) throws Exception {
        make(a);
    }
    void two(String b) throws Exception {
        make(b);
    }
}
`
	dir := resolveTree(t, map[string]string{"Helper.java": src})
	var got []finding.Finding
	for _, f := range resolveScan(t, dir, scan.Options{}).Document.Findings {
		if f.Rule == "java-java-security-Signature-getInstance" {
			got = append(got, f)
		}
	}
	if len(got) != 1 || got[0].Line != 4 || got[0].Status != finding.StatusUnknown {
		t.Fatalf("want one unknown finding at line 4, got %+v", got)
	}

	readable := strings.Replace(src, "make(b);", `make("SHA256withRSA");`, 1)
	dir = resolveTree(t, map[string]string{"Helper.java": readable})
	res := resolveScan(t, dir, scan.Options{})
	rsa := false
	for _, f := range resolveAt(res, "Helper.java", 10) {
		rsa = rsa || (f.Algorithm == "RSA" && f.Status == finding.StatusResolved)
	}
	if !rsa {
		t.Fatalf("a call site with a readable value must keep its resolved finding: %+v", res.Document.Findings)
	}
}

// A committed properties file can match a .gitignore rule. Without git it is
// still consulted for the values code reads, and is not scanned itself.
func TestIgnoredConfigFileIsConsultedWithoutGit(t *testing.T) {
	t.Parallel()
	code := `import java.util.Properties;
import javax.crypto.Cipher;
class A {
    void f(Properties p) throws Exception {
        String alg = p.getProperty("app.cipher", "AES/ECB/PKCS5Padding");
        Cipher.getInstance(alg);
    }
}
`
	cases := []struct {
		name, file, content string
		want                string
	}{
		{"properties", "app.properties", "app.cipher=AES/GCM/NoPadding\n", finding.StatusAmbiguous},
		{"env files stay unread", ".env", "app.cipher=AES/GCM/NoPadding\n", finding.StatusResolved},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := resolveTree(t, map[string]string{"A.java": code, tc.file: tc.content, ".gitignore": tc.file + "\n"})
			res := resolveScan(t, dir, scan.Options{})
			found := false
			for _, f := range res.Document.Findings {
				if f.File == tc.file {
					t.Errorf("an ignored file must not produce findings: %+v", f)
				}
				if f.File == "A.java" && f.Line == 6 && f.Status == tc.want {
					found = true
				}
			}
			if !found {
				t.Fatalf("no %s finding at A.java:6: %+v", tc.want, res.Document.Findings)
			}
		})
	}
}
