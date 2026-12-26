package java

// node is a parser-neutral syntax tree node. The tree-sitter adapter
// (parse_gts.go, built only with the gotreesitter_no_copyleft tag) converts
// the parser's tree into this shape once, so the extractor below never
// imports the parser and compiles in every build.
type node struct {
	kind  string
	start int // byte offset into the parsed source
	end   int
	named bool
	err   bool // ERROR node or MISSING token
	kids  []*node
	// fields[i] is the grammar field name of kids[i], or "".
	fields []string
}

// field returns the first child stored under the given grammar field name.
func (n *node) field(name string) *node {
	if n == nil {
		return nil
	}
	for i, f := range n.fields {
		if f == name {
			return n.kids[i]
		}
	}
	return nil
}

// firstKind returns the first named child of the given kind.
func (n *node) firstKind(kind string) *node {
	if n == nil {
		return nil
	}
	for _, k := range n.kids {
		if k.kind == kind {
			return k
		}
	}
	return nil
}

func isComment(kind string) bool { return kind == "line_comment" || kind == "block_comment" }
