package core_test

import (
	"encrypinv/internal/core/readers/pem"
	"testing"
)

func FuzzPemreader(f *testing.F) { creaderFuzz(f, "pem", pem.Reader{}) }
