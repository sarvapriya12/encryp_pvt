// Package python reads Python source into observations: calls with arguments,
// imports, string and number literals, module and class constants.
//
// The reader is an in-tree tokenizer and recursive-descent parser (standard
// library only; see docs/history/stages/05-readers-go-python-java/answers/python-reader/decisions.md
// for why it is used instead of a tree-sitter grammar). It never executes
// anything and holds no algorithm knowledge: it records symbols, resolved
// import paths, literal and constant arguments, and leaves their meaning to
// later stages.
//
// # What it reports
//
//	call      Symbol is the callee with its head resolved through the imports
//	          and simple aliases of the file ("from hashlib import md5 as m"
//	          makes m(x) the symbol "hashlib.md5"). A call inside a chain is
//	          written "a.b().c"; a head that is not a name is written "?".
//	          Names that are shadowed (parameters, local assignments), bound by
//	          conflicting imports, or not imported stay as written.
//	import    Symbol is the module or qualified name, Value the alias. A star
//	          import is "module.*". Relative imports keep their dots.
//	constant  Module-level and class-level UPPER_CASE assignments. Symbol is
//	          the name ("Class.NAME" in a class), Value the folded literal.
//	literal   Strings and numbers that are not a direct call argument or a
//	          constant value. Strings that read as prose are not reported.
//
// Call arguments keep their keyword names. A name that is a constant of the
// file is Resolved with a Provenance such as "const NAME at app/x.py:4"; literal
// concatenation, implicit concatenation, integer arithmetic and f-strings whose
// holes are literals or constants fold the same way. Everything else is left
// unresolved with the original expression text.
//
// Comments are never tokens. A string that is a whole statement (a docstring) is
// skipped. Function is the innermost enclosing def; a method reports its own
// name, a lambda reports the def around it.
package python

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
)

// Reader implements observe.Reader for Python files.
type Reader struct{}

// New returns a Python reader.
func New() observe.Reader { return Reader{} }

// Read parses f and returns its observations in canonical order. A file that
// does not parse completely still yields what could be read; the error is only
// non-nil for cancellation or an internal failure.
func (Reader) Read(ctx context.Context, f observe.File) (obs []observe.Observation, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w := &walker{ctx: ctx, f: f, classes: map[string]*scope{}}
	defer func() {
		if r := recover(); r != nil {
			if e, ok := r.(error); ok && ctx.Err() != nil && errors.Is(e, ctx.Err()) {
				obs, err = nil, ctx.Err()
				return
			}
			obs, err = finish(w.out), fmt.Errorf("python reader: internal error in %s: %v", f.Path, r)
		}
	}()
	w.src = string(f.Content)
	w.li = lines.NewLineIndex(f.Content)
	toks, lerr := lex(ctx, w.src, 0, len(w.src), false)
	if lerr != nil {
		return nil, lerr
	}
	p := &parser{ctx: ctx, src: w.src, toks: toks}
	stmts := p.parseFile()
	w.run(stmts)
	return finish(w.out), nil
}

// finish sanitises every string and puts the observations in canonical order.
func finish(out []observe.Observation) []observe.Observation {
	for i := range out {
		o := &out[i]
		o.Function = observe.Sanitize(o.Function)
		o.Symbol = observe.Sanitize(o.Symbol)
		o.Value = observe.Sanitize(o.Value)
		o.Raw = observe.Sanitize(o.Raw)
		for j := range o.Args {
			a := &o.Args[j]
			a.Value = observe.Sanitize(a.Value)
			a.Name = observe.Sanitize(a.Name)
			a.Resolved = observe.Sanitize(a.Resolved)
			a.Provenance = observe.Sanitize(a.Provenance)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return observe.Less(out[i], out[j]) })
	return out
}
