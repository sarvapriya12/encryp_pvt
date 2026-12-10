package core_test

import (
	"encrypinv/internal/core/readers/rust"
	"testing"
)

func FuzzRustreader(f *testing.F) { creaderFuzz(f, "rust", rust.Reader{}) }
