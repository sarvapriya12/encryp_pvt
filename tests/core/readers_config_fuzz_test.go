package core_test

import (
	"encrypinv/internal/core/readers/config"
	"testing"
)

func FuzzCfgreader(f *testing.F) {
	creaderFuzz(f, "config", config.Reader{}.WithData(testReaderData(f)))
}
