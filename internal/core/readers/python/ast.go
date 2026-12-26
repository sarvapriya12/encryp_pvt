package python

// ast.go: the small syntax tree the parser builds. It keeps only what the
// reader needs: calls, names, attribute chains, literals and the statements
// that bind names or open scopes.

type ekind uint8

const (
	eName ekind = iota
	eAttr
	eCall
	eSubscript
	eStr
	eNum
	eConst // True, False, None, ...
	eBin
	eUnary
	eSeq   // tuple, list, set, dict, comprehension, lambda, conditional and other walk-only nodes
	eOther // anything else with children
)

type expr struct {
	kind       ekind
	start, end int
	s          string // name, attribute, number lexeme, constant, operator
	a          *expr  // attribute/subscript/call base; left operand
	b          *expr  // right operand
	args       []*carg
	kids       []*expr
	str        *strExpr
}

type carg struct {
	name       string
	star       int // 0, 1 for *x, 2 for **x
	val        *expr
	start, end int
}

// part is a piece of a (possibly implicitly concatenated) string expression.
type part struct {
	lit     string
	hole    *expr // parsed hole expression, nil when it could not be parsed
	isHole  bool
	plain   bool // hole without conversion, format spec or '=' specifier
	unknown bool // hole whose expression text could not be parsed
}

type strExpr struct {
	parts   []part
	isBytes bool
	isF     bool
}

type skind uint8

const (
	stExpr skind = iota
	stDocString
	stAssign
	stAug
	stImport
	stDef
	stClass
	stCompound
	stBlock
	stOther
)

type importSpec struct {
	path  string // module path or qualified name
	alias string
	star  bool
	from  bool   // from-import: path is the qualified name
	bind  string // local name bound, "" for star imports
	pos   int
}

type stmt struct {
	kind       skind
	start, end int
	keyword    string  // compound header, for bindings such as with ... as name
	exprs      []*expr // evaluated in the enclosing scope, in source order
	sig        []*expr // def parameter defaults and annotations: lexically inside the def
	targets    []*expr // assignment/loop/with targets
	value      *expr
	name       string
	params     []string
	sigParams  []string // parameters as written, with the stars of *args and **kw
	nameAt     int      // offset of the def's name
	body       []*stmt
	imports    []importSpec
	sc         *scope // set by the walker's prepare pass for def and class
}
