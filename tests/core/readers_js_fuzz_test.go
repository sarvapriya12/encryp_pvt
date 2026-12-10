package core_test

import (
	"encrypinv/internal/core/readers/js"
	"testing"
)

func FuzzJsreader(f *testing.F) { creaderFuzz(f, "javascript", js.Reader{}) }
