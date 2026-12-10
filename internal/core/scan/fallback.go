package scan

import (
	"fmt"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/observe"
)

// RuleLibraryImported is the rule id of the library fallback finding.
const RuleLibraryImported = "library-imported-unclassified"

// libraryFallback is the last resort for a file in which no call was
// classified: when it imports a module whose crypto APIs the knowledge base
// binds, say so. The finding is evidence "mentioned", status unknown, low
// confidence: the file uses a crypto library in a way the bindings do not
// reach (an object method, a wildcard import, a call shape not described), and
// the scanner does not know what it does with it. Importing a module only
// nominates it; nothing is claimed about an algorithm.
func (fc *fileCtx) libraryFallback(cx string) []finding.Finding {
	seen := map[string]bool{}
	var names []string
	var first observe.Observation
	why := ""
	for _, imp := range fc.imports {
		ex, ok := fc.e.ix.libraryImport(imp.Lang, imp.Symbol)
		if !ok || seen[imp.Symbol] {
			continue
		}
		seen[imp.Symbol] = true
		if len(names) == 0 {
			first, why = imp, ex
		}
		names = append(names, imp.Symbol)
	}
	if len(names) == 0 {
		return nil
	}
	return []finding.Finding{{
		Rule: RuleLibraryImported, File: first.File, Line: first.Line, Col: first.Col, Function: first.Function,
		Evidence: "mentioned", Context: cx, Status: finding.StatusUnknown, Confidence: "low",
		Detail: fmt.Sprintf("imports %s, which the knowledge base knows as crypto (%s), but no call in this file was classified: the library is used and what it is used for is not known", strings.Join(names, ", "), why),
	}}
}
