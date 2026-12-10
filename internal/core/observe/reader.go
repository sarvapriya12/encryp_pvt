package observe

import (
	"context"
	"errors"
	"fmt"
)

// File is the input of a reader: one source file already read into memory.
// The reader treats Content as bytes: it must survive a BOM, CRLF line ends
// and invalid UTF-8 without panicking, and it must never execute anything.
type File struct {
	// Path is the repo-relative path with forward slashes. It becomes
	// Observation.File.
	Path string
	// Lang is the language name (see Observation.Lang).
	Lang string
	// Content is the file bytes.
	Content []byte
}

// New starts an observation of kind k at line:col of this file with File and
// Lang filled in, so readers cannot forget them.
func (f File) New(k Kind, line, col int) Observation {
	return Observation{Kind: k, Lang: f.Lang, File: f.Path, Line: line, Col: col}
}

// Reader turns one file into observations.
//
// Contract:
//   - Return observations in the order given by Less (call Sort if unsure).
//   - Never report text from comments, docstrings or prose.
//   - Hold no algorithm knowledge (see the package documentation).
//   - Honour ctx: stop and return ctx.Err() when it is cancelled.
//   - Do not panic on any input; an unparseable construct becomes an
//     ArgUnknown argument or is skipped, and a file that cannot be read at all
//     returns an error.
//   - Return partial results together with a nil error when only parts of the
//     file are malformed (syntax errors are normal in real repositories).
type Reader interface {
	Read(ctx context.Context, f File) ([]Observation, error)
}

// ReaderFunc adapts a function to the Reader interface.
type ReaderFunc func(ctx context.Context, f File) ([]Observation, error)

// Read calls fn.
func (fn ReaderFunc) Read(ctx context.Context, f File) ([]Observation, error) { return fn(ctx, f) }

// ErrNoReader is returned (wrapped) by Readers.Read when no reader is
// registered for a file's language. The scanner counts such files as skipped
// instead of failing the scan.
var ErrNoReader = errors.New("observe: no reader for language")

// Readers maps a language name to its reader. It implements Reader by
// dispatching on File.Lang.
type Readers map[string]Reader

// Read dispatches f to the reader registered for f.Lang.
func (r Readers) Read(ctx context.Context, f File) ([]Observation, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rd, ok := r[f.Lang]
	if !ok || rd == nil {
		return nil, fmt.Errorf("%w %q (file %s)", ErrNoReader, f.Lang, f.Path)
	}
	return rd.Read(ctx, f)
}

// Checked wraps a reader and verifies its output: every observation must pass
// Validate, belong to the input file and language, and the slice must be in
// canonical order. It is meant for tests and for a --strict scan, not for the
// hot path.
func Checked(r Reader) Reader {
	return ReaderFunc(func(ctx context.Context, f File) ([]Observation, error) {
		obs, err := r.Read(ctx, f)
		for i, o := range obs {
			if verr := o.Validate(); verr != nil {
				return obs, fmt.Errorf("observe: reader output %d of %s: %w", i, f.Path, verr)
			}
			if o.File != f.Path || o.Lang != f.Lang {
				return obs, fmt.Errorf("observe: reader output %d of %s is labelled %s/%s", i, f.Path, o.Lang, o.File)
			}
			if i > 0 && Less(o, obs[i-1]) {
				return obs, fmt.Errorf("observe: reader output of %s is not in canonical order at index %d", f.Path, i)
			}
		}
		return obs, err
	})
}
