package core_test

import (
	"encrypinv/internal/core/readers/manifest"
	"testing"
)

func FuzzMfreader(f *testing.F) { creaderFuzz(f, "manifest", manifest.Reader{}) }
