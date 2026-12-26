package core_test

import (
	"encrypinv/internal/core/readers/csharp"
	"testing"
)

func FuzzCsreader(f *testing.F) { creaderFuzz(f, "csharp", csharp.Reader{}) }
