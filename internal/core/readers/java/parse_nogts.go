//go:build !(gotreesitter_no_copyleft && (!grammar_subset || grammar_subset_java))

package java

import (
	"context"
	"errors"
	"time"
)

// treeParserLinked is false in the default build: the tree-sitter grammar is
// not linked (see parse_gts.go), and every file is read by the tokenizer
// fallback.
const treeParserLinked = false

var errNoTreeParser = errors.New("java: tree-sitter grammar not linked in this build (needs the gotreesitter_no_copyleft tag)")

func parseTree(context.Context, []byte, time.Duration) (*node, error) {
	return nil, errNoTreeParser
}
