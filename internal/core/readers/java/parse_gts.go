//go:build gotreesitter_no_copyleft && (!grammar_subset || grammar_subset_java)

package java

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	ts "github.com/odvcencio/gotreesitter"
	gjava "github.com/odvcencio/gotreesitter/grammars/java"
)

// treeParserLinked is true in builds that link the tree-sitter Java grammar.
//
// Why a build tag: gotreesitter's grammars/runtime package, which every
// grammar package imports, compiles hand-ported scanners for the caddy,
// disassembly and nim grammars (GPL-3.0 and MPL-2.0 upstream) unless the
// gotreesitter_no_copyleft tag is set. Importing it without the tag would put
// that code into the default binary, so the import is only compiled when the
// tag is present. See answers/java-reader/decisions.md.
const treeParserLinked = true

// parseTree parses src with the tree-sitter Java grammar and converts the
// result into the parser-neutral node tree. A parse that stops early (context
// cancelled, timeout, resource limit) is reported as an error: its partial
// tree is not trusted.
func parseTree(ctx context.Context, src []byte, timeout time.Duration) (root *node, err error) {
	defer func() {
		if r := recover(); r != nil {
			root, err = nil, fmt.Errorf("java: tree-sitter panic: %v", r)
		}
	}()
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := pctx.Err(); err != nil {
		return nil, err
	}
	lang := gjava.Language()
	p := ts.NewParser(lang)
	var cancelled uint32
	p.SetCancellationFlag(&cancelled)
	p.SetTimeoutMicros(uint64(timeout / time.Microsecond))
	stop := context.AfterFunc(pctx, func() { atomic.StoreUint32(&cancelled, 1) })
	defer stop()

	tree, perr := p.ParseStrict(src)
	if tree == nil {
		if perr == nil {
			perr = fmt.Errorf("java: tree-sitter returned no tree")
		}
		return nil, perr
	}
	defer tree.Release()
	if cerr := pctx.Err(); cerr != nil {
		return nil, cerr
	}
	if perr != nil {
		return nil, perr
	}
	rn := tree.RootNode()
	if rn == nil {
		return &node{kind: "program", named: true}, nil
	}
	return convert(rn, lang, 0), nil
}

func convert(n *ts.Node, lang *ts.Language, depth int) *node {
	out := &node{
		kind:  n.Type(lang),
		start: int(n.StartByte()),
		end:   int(n.EndByte()),
		named: n.IsNamed(),
		err:   n.IsError() || n.IsMissing(),
	}
	if depth > maxDepth {
		return out
	}
	cc := n.ChildCount()
	if cc == 0 {
		return out
	}
	out.kids = make([]*node, 0, cc)
	out.fields = make([]string, 0, cc)
	for i := 0; i < cc; i++ {
		c := n.Child(i)
		if c == nil {
			continue
		}
		out.kids = append(out.kids, convert(c, lang, depth+1))
		out.fields = append(out.fields, n.FieldNameForChild(i, lang))
	}
	return out
}
