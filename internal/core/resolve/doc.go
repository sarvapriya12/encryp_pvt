// Package resolve is the weakness package of the scanner: it lets the scanner
// see through the things that hide an algorithm from a call read on its own,
// without guessing.
//
//   - Variables. A plain name given as an argument is followed to the values the
//     file assigns it (locals, fields, and behind them constructor or method
//     parameters through their callers in the same file). See flow.go.
//   - One-hop wrappers. A repository function whose parameter flows directly
//     into the argument of a known sink call (a call that the knowledge base
//     binds, and that reads that argument) is a wrapper. A call to the wrapper
//     is rewritten into the sink call it stands for, with the wrapper's
//     parameter replaced by the call's argument, so the engine reads
//     digest_with("md5", data) as hashlib.new("md5", data). Only one hop: a
//     wrapper of a wrapper is not followed and ends unknown, and a name that
//     several definitions share is reported as ambiguous with the candidate
//     definitions listed, never picked.
//   - Constants of other files. An identifier argument that no reader could
//     fold (the reader only sees its own file) is looked up among the
//     constants (const, final, UPPER_CASE) of the other files through the
//     imports of the file that uses it. A value is set only when every
//     matching definition says the same thing; the provenance names the
//     defining file and line.
//   - Config lookup. An argument that is a read of a config key (an
//     environment variable, a properties key) is looked up in the config files
//     of the repository (.env, .properties, .yml). Every value found, and the
//     default written in the code, becomes one candidate; the engine reports
//     one value as a low-confidence resolution and several as an ambiguous
//     finding with the candidates listed. No value found stays unknown, with
//     the expression shown.
//
// # How it plugs into the scanner
//
// The scanner reads every file twice: the first pass only builds a
// FileSummary per file (Summarize); NewRepo merges the summaries; the second
// pass hands each file's observations to Repo.Rewrite, which returns the
// observations the engine should match. Nothing is evaluated: the package
// rewrites observations and annotates them (Observation.Via, Group,
// MaxConfidence), and the engine does the matching and the reporting.
//
// # What it never does
//
// It never executes code and never evaluates an expression. It follows names
// only through what the readers saw: imports, definitions, constants, plain
// assignments. It holds no algorithm knowledge: which calls are sinks and
// which of their arguments matter comes from the knowledge base through the
// Sinks interface. The few language rules it does hold (how a module path is
// derived from a file path, which expressions read an environment variable or
// a properties file) are syntax and library conventions, listed in
// configread.go and in the matching functions.
package resolve
