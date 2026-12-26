package core_test

import (
	"testing"

	"encrypinv/internal/core/suppress"
)

// Both files are written by users or tools, so no input may panic.
func FuzzSuppressFiles(f *testing.F) {
	f.Add([]byte("app/** md5-rule reason\n"))
	f.Add([]byte(`{"version":1,"entries":[{"fingerprint":"fp0-x"}]}`))
	f.Add([]byte("\xef\xbb\xbf# c\r\n[a-"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = suppress.ParseIgnoreFile("f", data)
		_, _ = suppress.ParseBaseline("f", data)
	})
}
