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
