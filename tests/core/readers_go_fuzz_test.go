package core_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"encrypinv/internal/core/observe"
	golang "encrypinv/internal/core/readers/golang"
	"encrypinv/internal/core/walk"
)

// FuzzGoreaderRead feeds arbitrary bytes to the Go reader. It must not panic,
// must return a nil error for a live context, and every observation must pass
// observe.Validate, be in canonical order, lie inside the file and never start
// inside a comment.
func FuzzGoreaderRead(f *testing.F) {
	seeds := []string{
		"",
		"package p\n",
		"\xef\xbb\xbfpackage p\r\nimport \"crypto/md5\"\r\nfunc f() { md5.Sum(nil) }\r\n",
		"package p\nfunc f() { use(\"a\xffb\", 1<<2, \"x\"+\"y\") }\n",
		"import \"crypto/tls\"\nvar c = &tls.Config{MinVersion: tls.VersionTLS10, InsecureSkipVerify: true}\n",
		"package p\nconst (\n\tA = iota\n\tB\n\tC = A + B<<3\n)\nvar x = []struct{ n int }{{A}, {B}}\n",
		"package p\n// md5.Sum(\"c\")\n/* des.New(\"c\") */\nvar s = `// raw /* x */`\n",
		"package p\nfunc (r *T[K, V]) m() { go func() { defer r.f(1, \"s\") }() }\n",
		"package p\nimport (\n\t. \"a/b\"\n\t_ \"c/d\"\n\te \"f/g\"\n)\nvar _ = e.X(Y, Z...)\n",
		"\x00\x01\x02\xff\xfe package \"",
		"package p\nvar x = " + string(make([]byte, 40)) + "\n",
		"func f() { use(1 }\nfunc g() {",
		"package p\nconst a = 1 << 100000\nconst b = 1 / 0\nconst c = c + 1\n",
	}
	if dir := os.Getenv("ENCRYP_TEST_REPOS"); dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, "go", "app", "crypto.go")); err == nil {
			seeds = append(seeds, string(b))
		}
	} else if b, err := os.ReadFile(filepath.Join("..", "..", "_workspace", "test_repos", "go", "app", "crypto.go")); err == nil {
		seeds = append(seeds, string(b))
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	checked := observe.Checked(golang.New())
	f.Fuzz(func(t *testing.T, data []byte) {
		file := observe.File{Path: "fuzz/x.go", Lang: "go", Content: data}
		obs, err := checked.Read(context.Background(), file)
		if err != nil {
			t.Fatalf("Read(%q): %v", data, err)
		}
		li := walk.NewLineIndex(data)
		maxLine := li.Count()
		if maxLine < 1 {
			maxLine = 1
		}
		for _, o := range obs {
			if o.Line > maxLine {
				t.Fatalf("observation beyond the last line (%d): %+v", maxLine, o)
			}
		}
		goreaderAssertNoneInComments(t, obs, data)
	})
}
