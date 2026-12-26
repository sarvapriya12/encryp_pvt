package core_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/python"
)

// FuzzPyreaderRead feeds arbitrary bytes to the Python reader. It must never
// panic, hang, return an internal error, or emit an observation that fails
// observe.Validate or breaks the canonical order.
func FuzzPyreaderRead(f *testing.F) {
	seeds := []string{
		"",
		"\xef\xbb\xbf",
		"import hashlib\nhashlib.md5(b'x').hexdigest()\n",
		"from a import b as c\nc(1, k=\"v\", *r, **kw)\n",
		"X = 'a' 'b' + f\"{Y}\"\nclass C:\n    Z = 1\n    def m(self): return self.Z\n",
		"def f(a, (b, c)):\r\n\treturn a\r\n",
		"print \"x\", f(1)\n",
		"x = (1,\ndef g():\n    f(2)\n",
		"s = '''unterminated\n",
		"x = f\"{a!r:>{w}} {{b}} {c=}\"\n",
		"match x:\n    case [a] if f(a):\n        pass\n",
		"lambda: (yield)\n@d(1)\nasync def f(): await g()\n",
		"\x00\xff\xfe(((",
		"x = " + string(make([]byte, 0)) + "[[[[[[{{{{(((\n",
		"1e+ 0x 1__0 $ ? ` \\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	for _, name := range []string{"aes_modes.py", "asym.py", "hashes.py", "indirect.py", "signals.py", "handwritten.py"} {
		if b, err := os.ReadFile(filepath.Join("..", "..", "_workspace", "test_repos", "python", "app", name)); err == nil {
			f.Add(b)
		}
	}
	rd := observe.Checked(python.New())
	f.Fuzz(func(t *testing.T, data []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		obs, err := rd.Read(ctx, observe.File{Path: "fuzz/x.py", Lang: "python", Content: data})
		if err != nil {
			t.Fatalf("Read(%q): %v", data, err)
		}
		for _, o := range obs {
			if verr := o.Validate(); verr != nil {
				t.Fatalf("Read(%q): %v", data, verr)
			}
		}
	})
}
