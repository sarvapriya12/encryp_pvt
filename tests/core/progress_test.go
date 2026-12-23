package core_test

import (
	"context"
	"sync"
	"testing"

	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// The progress hook counts every file once per pass, never goes backwards in
// total, ends at the total, and does not change the result.
func TestScanReportsProgressWithoutChangingTheResult(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"a.py":   "import hashlib\nhashlib.md5(b'x')\n",
		"b.py":   "import hashlib\nhashlib.sha1(b'x')\n",
		"c.go":   "package c\n",
		"d.java": "class D {}\n",
	}
	for _, noResolve := range []bool{false, true} {
		var mu sync.Mutex
		var last, total, calls int
		root := resolveTree(t, files)
		opts := scan.Options{NoResolve: noResolve, Walk: walk.Options{Git: walk.GitOff}}
		plain, err := scan.Run(context.Background(), root, resolveKB(t), scan.DefaultReaders(), opts)
		if err != nil {
			t.Fatal(err)
		}
		opts.Progress = func(done, tot int) {
			mu.Lock()
			defer mu.Unlock()
			calls++
			last, total = max(last, done), tot
		}
		res, err := scan.Run(context.Background(), root, resolveKB(t), scan.DefaultReaders(), opts)
		if err != nil {
			t.Fatal(err)
		}
		passes := 2
		if noResolve {
			passes = 1
		}
		if total != len(files)*passes || last != total || calls != total {
			t.Errorf("NoResolve=%v: %d calls, last %d of %d, want %d steps", noResolve, calls, last, total, len(files)*passes)
		}
		if len(res.Document.Findings) != len(plain.Document.Findings) {
			t.Errorf("NoResolve=%v: progress changed the findings", noResolve)
		}
	}
}
