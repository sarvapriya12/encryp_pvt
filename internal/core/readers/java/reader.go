// Package java reads Java source files into observations (calls,
// constructors, imports, constants, string and number literals) without
// holding any knowledge about algorithms: it records what the file says, with
// qualified names resolved through the file's own imports, and leaves meaning
// to later stages.
//
// What it reports
//
//   - call: method invocations, "new T(...)" constructor calls and explicit
//     this(...)/super(...) calls. Symbol is qualified through single-type
//     imports, single static imports and the declared type of a local
//     variable, parameter or field ("g.initialize(1024)" with
//     "KeyPairGenerator g" becomes java.security.KeyPairGenerator.initialize).
//     Names that wildcard imports, java.lang or the same package could supply
//     stay as written; the import observations of the file carry the wildcard
//     prefixes. A call on the result of another call is written
//     "recv().method" with the receiver symbol in front. Function is the
//     innermost enclosing method or constructor; lambda bodies are read and
//     report the enclosing method.
//   - import: Symbol is the path ("javax.crypto.Cipher", "java.util.*",
//     "a.B.member" for static imports; Raw shows "static").
//   - constant: static final fields, interface constants, and any final
//     field or local that folds to a value. Value is the folded value.
//   - literal: string, character and number literals that are not already an
//     argument of a call or part of a folded constant; boolean and null
//     literals only as the result of a lambda.
//
// Arguments are literals, identifiers or expressions. Identifiers and
// expressions that fold through same-file constants and literal
// concatenation carry Resolved and Provenance; everything else keeps the
// source text and no resolved value. Comments and Javadoc never produce
// observations (the parser keeps them out of the tree; the tokenizer drops
// them).
//
// # Parsing
//
// With the gotreesitter_no_copyleft build tag the reader parses with the
// tree-sitter Java grammar (pure Go, MIT). Without it (the default build) it
// uses the in-package tokenizer, because linking the grammar without that tag
// would also link GPL-derived scanner code (see parse_gts.go). Either way a
// failed or timed-out parse, or a file over MaxParseBytes, falls back to the
// tokenizer for that file. Use ReadResult to learn whether a file was read
// completely.
package java

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"encrypinv/internal/core/lines"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readerdata"
)

// Lang is the language name used in observations.
const Lang = "java"

// Reader reads Java files. The zero value is ready to use and safe for
// concurrent use.
type Reader struct {
	// Timeout bounds the parse of one file; zero means DefaultTimeout. A
	// parse that does not finish in time is dropped and the file is read by
	// the tokenizer instead.
	Timeout time.Duration
	// MaxParseBytes is the largest file handed to the parser (the parser needs
	// several times the file size in memory); larger files are read by the
	// tokenizer. Zero means DefaultMaxParseBytes. The walker's own size cap
	// (walk.DefaultMaxFileSize) still decides which files are read at all.
	MaxParseBytes int

	data readerdata.Data
}

var _ observe.Reader = Reader{}

// WithData returns a reader configured with knowledge-sourced tables.
func (r Reader) WithData(d readerdata.Data) observe.Reader {
	r.data = d
	return r
}

// Result is what ReadResult returns besides the observations.
type Result struct {
	Observations []observe.Observation
	// Partial is true when the observations may be incomplete: the tree has
	// syntax errors, or the file was read by the tokenizer.
	Partial bool
	// ErrorNodes counts ERROR and MISSING nodes of a parsed tree.
	ErrorNodes int
	// Tokenizer is true when the tokenizer produced the observations.
	Tokenizer bool
	// Reason says why Partial is set ("", "syntax errors", "tokenizer: ...").
	Reason string
	// Skipped is set for content that is not read as Java ("binary", "empty").
	Skipped string
}

// TreeParserLinked reports whether this build links the tree-sitter grammar.
func TreeParserLinked() bool { return treeParserLinked }

// Read implements observe.Reader.
func (r Reader) Read(ctx context.Context, f observe.File) ([]observe.Observation, error) {
	res, err := r.ReadResult(ctx, f)
	if err != nil {
		return res.Observations, err
	}
	return append(res.Observations, nameReferences(res.Observations, r.data)...), nil
}

// ReadResult reads one file and reports whether the result is partial. It
// never panics; a cancelled context returns ctx.Err().
func (r Reader) ReadResult(ctx context.Context, f observe.File) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	if f.Lang == "" {
		f.Lang = Lang
	}
	src, hadBOM := lines.StripBOM(f.Content)
	base := 0
	if hadBOM {
		base = len(f.Content) - len(src)
	}
	if len(src) == 0 {
		return Result{Skipped: "empty"}, nil
	}
	head := src
	if len(head) > maxHeaderBytes {
		head = head[:maxHeaderBytes]
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return Result{Skipped: "binary"}, nil
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxParse := r.MaxParseBytes
	if maxParse <= 0 {
		maxParse = DefaultMaxParseBytes
	}

	reason := ""
	switch {
	case !treeParserLinked:
		reason = "tokenizer: tree-sitter grammar not linked in this build"
	case len(src) > maxParse:
		reason = fmt.Sprintf("tokenizer: file larger than the parse cap (%d bytes)", maxParse)
	default:
		res, err := r.parseAndExtract(ctx, f, src, base, timeout)
		if err == nil {
			return res, nil
		}
		if cerr := ctx.Err(); cerr != nil {
			return Result{}, cerr
		}
		reason = "tokenizer: " + err.Error()
	}
	obs, err := safeFallback(f, src, base)
	if err != nil {
		return Result{}, err
	}
	observe.Sort(obs)
	return Result{Observations: obs, Partial: true, Tokenizer: true, Reason: reason}, nil
}

func (r Reader) parseAndExtract(ctx context.Context, f observe.File, src []byte, base int, timeout time.Duration) (res Result, err error) {
	defer func() {
		if p := recover(); p != nil {
			res, err = Result{}, fmt.Errorf("java: extractor panic: %v", p)
		}
	}()
	root, err := parseTree(ctx, src, timeout)
	if err != nil {
		return Result{}, err
	}
	obs, errNodes := extractTree(f, src, base, root)
	observe.Sort(obs)
	res = Result{Observations: obs, ErrorNodes: errNodes}
	if errNodes > 0 {
		res.Partial = true
		res.Reason = "syntax errors"
	}
	return res, nil
}

func safeFallback(f observe.File, src []byte, base int) (obs []observe.Observation, err error) {
	defer func() {
		if p := recover(); p != nil {
			obs, err = nil, errors.New("java: tokenizer panic: "+fmt.Sprint(p))
		}
	}()
	return fallbackExtract(f, src, base), nil
}
