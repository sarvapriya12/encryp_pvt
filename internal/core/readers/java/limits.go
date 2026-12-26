package java

import "time"

// Defaults for the zero Reader.
const (
	// DefaultTimeout bounds the parse of one Java file before falling back to the tokenizer.
	DefaultTimeout = 10 * time.Second
	// DefaultMaxParseBytes is the largest file handed to the tree-sitter parser.
	DefaultMaxParseBytes = 2 << 20
)

// maxHeaderBytes bounds the prefix scanned for NUL bytes to detect binary files.
const maxHeaderBytes = 8000

// maxDepth bounds recursion on hostile input (deeply nested expressions).
const maxDepth = 4000

// maxGenericTokens bounds how many tokens a generic type argument list may span in fallback mode.
const maxGenericTokens = 60

// maxExprChain bounds how many receiver segments exprStart walks back over.
const maxExprChain = 16

// maxValueTokens bounds the right-hand side that is read, so that a hostile
// chain of assignments cannot make the pass quadratic.
const maxValueTokens = 64

// maxFoldDepth bounds recursion depth during Java constant expression folding.
const maxFoldDepth = 40
