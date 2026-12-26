package core_test

import "testing"

// A Ruby helper is followed, and the calls after its "end" are not inside it.
func TestRubyFunctionScopes(t *testing.T) {
	t.Parallel()
	const head = "require \"openssl\"\n"
	for name, src := range map[string]string{
		"method in a class": "class A\n  def inner(y)\n    if y\n      OpenSSL::Digest.new(y)\n    end\n  end\n\n  def run\n    inner(\"MD5\")\n  end\nend\n",
		"class method":      "module M\n  def self.inner(y)\n    OpenSSL::Digest.new(y)\n  end\n  def self.run\n    self.inner(\"MD5\")\n  end\nend\n",
		"two levels":        "def inner(y)\n  OpenSSL::Digest.new(y)\nend\ndef outer(z)\n  inner(z)\nend\nouter(\"MD5\")\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fs := matrixScan(t, "a.rb", head+src)
			if !mxHas(fs, mxAlg("MD5")) {
				t.Errorf("MD5 passed to a helper was not reported: %s", mxBrief(fs))
			}
		})
	}
	t.Run("call with another name is not the helper", func(t *testing.T) {
		t.Parallel()
		fs := matrixScan(t, "a.rb", head+"def inner(y)\n  puts(y)\nend\nOpenSSL::Digest.new(z)\ninner(\"MD5\")\n")
		if mxHas(fs, mxAlg("MD5")) {
			t.Errorf("a helper that hashes nothing reported MD5: %s", mxBrief(fs))
		}
	})
}
