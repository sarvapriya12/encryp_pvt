package core_test

import (
	"encrypinv/internal/core/readers/ts"
	"testing"
)

func FuzzTsreader(f *testing.F) { creaderFuzz(f, "typescript", ts.Reader{}) }
