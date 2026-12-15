package core_test

import (
	"sync"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/readerdata"
)

var (
	readerDataOnce sync.Once
	readerDataVal  readerdata.Data
	readerDataErr  error
)

func testReaderData(t testing.TB) readerdata.Data {
	t.Helper()
	readerDataOnce.Do(func() {
		kb, err := knowledge.Load(data.Knowledge())
		if err != nil {
			readerDataErr = err
			return
		}
		readerDataVal = kb.ReaderData()
	})
	if readerDataErr != nil {
		t.Fatalf("knowledge.Load: %v", readerDataErr)
	}
	return readerDataVal
}
