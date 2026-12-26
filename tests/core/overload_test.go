package core_test

import "testing"

// Java settles an overload by its argument count, so a call to one of two
// same-named wrappers with several sinks is not ambiguous.
func TestJavaOverloadedWrapperByArity(t *testing.T) {
	t.Parallel()
	res := fixesScanAndAdvise(t, map[string]string{"A.java": `import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
class A {
    private void check(char[] pw, byte[] salt, String algorithm, int n) throws Exception {
        check(pw, salt, algorithm, n, true);
    }
    private void check(char[] pw, byte[] salt, String algorithm, int n, boolean ok) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(pw, salt, n, 256);
        SecretKeyFactory.getInstance(algorithm);
    }
    void run(char[] pw, byte[] salt) throws Exception {
        check(pw, salt, "PBKDF2WithHmacSHA1", 1);
    }
}
`})
	for _, f := range res.Document.Findings {
		if f.Line == 12 && f.Algorithm == "PBKDF2-HMAC-SHA-1" {
			return
		}
	}
	t.Errorf("line 12 not resolved: %+v", res.Document.Findings)
}

// An overload that passes a fixed algorithm to its sibling is not recursion:
// the use must be reported.
func TestJavaOverloadDelegatesAConstant(t *testing.T) {
	t.Parallel()
	res := fixesScanAndAdvise(t, map[string]string{"A.java": `import java.security.MessageDigest;
class A {
    static final String DEFAULT = "SHA-1";
    static byte[] print(byte[] k) throws Exception {
        return print(k, DEFAULT);
    }
    static byte[] print(byte[] k, String alg) throws Exception {
        return MessageDigest.getInstance(alg).digest(k);
    }
    void run(byte[] k) throws Exception {
        print(k);
    }
}
`})
	for _, f := range res.Document.Findings {
		if f.Line == 5 && f.Algorithm == "SHA-1" {
			return
		}
	}
	t.Errorf("line 5 not resolved: %+v", res.Document.Findings)
}
