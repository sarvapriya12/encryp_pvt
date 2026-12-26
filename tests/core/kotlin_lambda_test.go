package core_test

import (
	"slices"
	"testing"

	"encrypinv/internal/core/finding"
)

// A trailing lambda is a call. A class or function body that follows a type name
// is not.
func TestKotlinTrailingLambdas(t *testing.T) {
	t.Parallel()
	t.Run("types before a brace are not constructions", func(t *testing.T) {
		t.Parallel()
		fs := matrixScan(t, "A.kt", `import javax.crypto.spec.SecretKeySpec

class Box : SecretKeySpec {
    fun key(): SecretKeySpec {
        return cached
    }
    fun other(): SecretKeySpec { return pick { a -> a } }
}
`)
		for _, f := range fs {
			if f.Line == 3 || f.Line == 4 || f.Line == 7 {
				t.Errorf("a type name was read as a call: %s", mxBrief(fs))
				break
			}
		}
	})
	t.Run("verifier on a builder chain", func(t *testing.T) {
		t.Parallel()
		for _, src := range []string{
			"import okhttp3.OkHttpClient\nfun f() {\n    OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()\n}\n",
			"import okhttp3.OkHttpClient\nfun f() {\n    OkHttpClient.Builder()\n        .hostnameVerifier { _, _ -> true }\n        .build()\n}\n",
			"import javax.net.ssl.HostnameVerifier\nfun f() {\n    val v = HostnameVerifier { _, _ -> true }\n}\n",
			"import javax.net.ssl.X509TrustManager\nfun f() {\n    val t = object : X509TrustManager {\n        override fun checkServerTrusted(c: Array<X509Certificate>, a: String) {}\n    }\n}\n",
		} {
			fs := matrixScan(t, "B.kt", src)
			if !slices.ContainsFunc(fs, mxFlag("insecure-config")) {
				t.Errorf("verifier that accepts every host was missed: %q %s", src, mxBrief(fs))
			}
		}
	})
}

func mxFlag(flag string) func(finding.Finding) bool {
	return func(f finding.Finding) bool { return slices.Contains(f.Flags, flag) }
}
