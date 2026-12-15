package python

// maxIndentLevels bounds the Python indentation stack depth.
const maxIndentLevels = 1000

// maxHoleNesting bounds nested f-string replacement holes.
const maxHoleNesting = 8

// maxExprDepth bounds expression recursion depth in the Python parser.
const maxExprDepth = 200

// maxChain bounds the longest operator or trailer chain parsed as one expression.
const maxChain = 20000

// maxFallbackSteps bounds tokens scanned by fallback error-recovery parsing.
const maxFallbackSteps = 200000

// maxStmtDepth bounds block nesting depth in the Python statement parser.
const maxStmtDepth = 150

// maxAliasDepth bounds variable alias chain resolution in scope lookup.
const maxAliasDepth = 8
