package golang

// Limits that keep constant folding cheap on hostile input.
const (
	// maxEvalSteps bounds AST nodes visited by one top-level constant evaluation.
	maxEvalSteps = 20000
	// maxEvalDepth bounds recursion depth during constant evaluation.
	maxEvalDepth = 4000
	// maxFoldString bounds the byte length of a folded string constant.
	maxFoldString = 4096
	// maxFoldBits bounds the bit width of a folded integer constant.
	maxFoldBits = 4096
	// maxShift bounds the shift count in constant bit-shift expressions.
	maxShift = 4096
)

// maxNameDepth bounds how much of a call chain a symbol spells out.
const maxNameDepth = 24

// maxSource bounds how much source text is looked at to build one Raw.
const maxSource = 1024
