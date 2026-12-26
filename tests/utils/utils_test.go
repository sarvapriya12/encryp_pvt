package utils_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/internal/utils"
)

func TestColorEnabled(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cases := []struct {
		name string
		env  map[string]string
		tty  bool
		flag bool
		want bool
	}{
		{"terminal", map[string]string{"TERM": "xterm"}, true, false, true},
		{"not a terminal", nil, false, false, false},
		{"NO_COLOR set", map[string]string{"NO_COLOR": "1", "TERM": "xterm"}, true, false, false},
		{"NO_COLOR empty is ignored", map[string]string{"NO_COLOR": "", "TERM": "xterm"}, true, false, true},
		{"dumb terminal", map[string]string{"TERM": "dumb"}, true, false, false},
		{"--no-color", map[string]string{"TERM": "xterm"}, true, true, false},
	}
	for _, c := range cases {
		if got := utils.ColorEnabled(env(c.env), c.tty, c.flag); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

func TestRelSlash(t *testing.T) {
	root := t.TempDir()
	got, err := utils.RelSlash(root, filepath.Join(root, "a", "b.go"))
	if err != nil || got != "a/b.go" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := utils.RelSlash(root, filepath.Join(root, "..", "elsewhere")); err == nil {
		t.Fatal("a path outside the root must be rejected")
	}
}

func TestIsBinary(t *testing.T) {
	if utils.IsBinary([]byte("plain text\n")) {
		t.Error("text flagged as binary")
	}
	if !utils.IsBinary([]byte("ab\x00cd")) {
		t.Error("NUL byte not detected")
	}
	late := append([]byte(strings.Repeat("a", 9000)), 0)
	if utils.IsBinary(late) {
		t.Error("only the first 8 KiB should be examined")
	}
}

func TestReadCapped(t *testing.T) {
	dir := t.TempDir()
	small, big := filepath.Join(dir, "s"), filepath.Join(dir, "b")
	_ = os.WriteFile(small, []byte("hello"), 0o644)
	_ = os.WriteFile(big, []byte(strings.Repeat("x", 100)), 0o644)
	if c, tooLarge, err := utils.ReadCapped(small, 10); err != nil || tooLarge || string(c) != "hello" {
		t.Fatalf("small file: %q %v %v", c, tooLarge, err)
	}
	if _, tooLarge, err := utils.ReadCapped(big, 10); err != nil || !tooLarge {
		t.Fatalf("big file should be reported as too large, got %v %v", tooLarge, err)
	}
	if c, tooLarge, err := utils.ReadCapped(big, -1); err != nil || tooLarge || len(c) != 100 {
		t.Fatalf("unlimited read: %d bytes, tooLarge=%v, err=%v", len(c), tooLarge, err)
	}
	if _, _, err := utils.ReadCapped(dir, 10); err == nil {
		t.Fatal("a directory is not a regular file")
	}
}
