package java

import (
	"strings"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readerdata"
)

// nameReferences reports knowledge-listed algorithm names that the file passes,
// as a whole string literal, to a constructor: a project's own
// new HmacSigner("HmacSHA256"). The rule is narrow on purpose. It needs an
// import of a library the listed names belong to, it looks at constructor
// calls only, and it skips exception types, whose string is a message.
func nameReferences(obs []observe.Observation, d readerdata.Data) []observe.Observation {
	names := d.References[Lang]
	if len(names) == 0 || !importsListedLibrary(obs, names) {
		return nil
	}
	var out []observe.Observation
	for _, o := range obs {
		if o.Kind != observe.KindCall || !strings.HasPrefix(o.Raw, "new ") || isThrowableName(o.Symbol) {
			continue
		}
		seen := map[string]bool{}
		for _, a := range o.Args {
			if a.Kind != observe.ArgLiteral || seen[a.Value] || !d.IsReference(Lang, a.Value) {
				continue
			}
			seen[a.Value] = true
			out = append(out, observe.Observation{
				Kind: observe.KindReference, Lang: o.Lang, File: o.File, Line: o.Line, Col: o.Col,
				Function: o.Function, Class: o.Class, Symbol: a.Value, Raw: a.Value,
			})
		}
	}
	return out
}

func importsListedLibrary(obs []observe.Observation, names map[string]string) bool {
	for _, o := range obs {
		if o.Kind != observe.KindImport {
			continue
		}
		for _, lib := range names {
			if strings.HasPrefix(o.Symbol, lib+".") {
				return true
			}
		}
	}
	return false
}

func isThrowableName(symbol string) bool {
	return strings.HasSuffix(symbol, "Exception") || strings.HasSuffix(symbol, "Error")
}
