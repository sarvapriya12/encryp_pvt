package core_test

import (
	"encrypinv/internal/core/readers/cpp"
	"testing"
)

func FuzzCppreader(f *testing.F) { creaderFuzz(f, "cpp", cpp.Reader{}) }
