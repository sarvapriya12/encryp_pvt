// Package observe defines the language-neutral observation model that every
// source reader produces and the Reader interface they implement.
//
// # What an observation is
//
// A reader walks one file and reports what is written there: a call with its
// arguments, an import, a string literal, a constant, a config key, a
// dependency, a PEM block. An observation only nominates; it is not a finding.
// Deciding that a call or a string names an algorithm, which algorithm, and
// whether that is a problem is the job of later stages that read data from
// data/knowledge/ (bindings, aliases, policy).
//
// # Readers hold no algorithm knowledge
//
// Nothing in this package, and nothing in a reader, may contain a table of
// algorithm names, library functions that are cryptographic, key sizes, or
// verdicts. Readers know syntax only: how a language writes calls, strings,
// imports and constants. A reader reports "Cipher.getInstance was called with
// the string AES/ECB/PKCS5Padding"; it never says "this is AES in ECB mode".
// This keeps the knowledge in one place (data) that can be updated without a
// release, and keeps readers testable without any cryptography data.
//
// # Field conventions by kind
//
//	call        Symbol is the callee: fully qualified when the reader can
//	            resolve it purely from imports and aliases in the same file,
//	            otherwise as written. Args are the argument list in order.
//	            Raw is the source text of the call (clipped, see ClipRaw).
//	import      Symbol is the imported path or qualified name; Value is the
//	            local alias if any.
//	literal     Value is the decoded text of a string literal (without quotes)
//	            or the lexeme of a number. Used for literals not already
//	            captured as the argument of a call.
//	constant    Symbol is the constant's name, Value its literal value when
//	            the right-hand side is a literal, Raw the declaration text.
//	config-key  Symbol is the key (dotted path for nested formats), Value the
//	            value as text.
//	dependency  Symbol is the package/artifact name, Value the version or
//	            version constraint as written.
//	pem         Symbol is the PEM label (for example the text after BEGIN);
//	            Value is empty; Args may carry reader-decoded facts such as
//	            key bits as literal arguments with a Name.
//	definition  A named function or method definition. Symbol is its bare
//	            name; Class is the enclosing class (Go: the receiver type);
//	            Function is the name calls inside its body report in their own
//	            Function field. Args are the parameters in order, each an
//	            identifier argument whose Value is the parameter name (a
//	            variadic or keyword-collecting parameter keeps its stars,
//	            "*args", "**kw", "...opts"). Raw is the clipped header. The
//	            position is the definition's name.
//	assignment  A plain "name = expression" binding of one simple name inside
//	            a function (or at module level when the name is not an
//	            UPPER_CASE constant). Symbol is the name; Args holds exactly
//	            one argument, the right-hand side, built like a call argument
//	            (literal, identifier or expression, with Resolved when the
//	            reader folded it); Raw is the clipped statement. A reader emits
//	            it only for single-target assignments and declarations; names
//	            bound by loops, "with", unpacking or augmented assignment are
//	            not reported, so a consumer must treat an assignment as "one
//	            of the bindings of the name", never as its only value.
//
// # Fields set by later stages, never by readers
//
// Via, Group and MaxConfidence are filled by the weakness package
// (internal/core/resolve) when it rewrites observations: Via says how a
// synthesised observation came about (a wrapper call, a config lookup, a
// constant of another file) and ends up in the finding's detail; Group ties
// together the alternatives of one use (several values found for one config
// key, several wrappers of one name) so the scanner reports them as one
// ambiguous finding; MaxConfidence caps the confidence of the finding.
//
// All strings must be valid UTF-8 (use Sanitize on file content) and all
// positions are 1-based; Col is a 1-based byte column, 0 meaning unknown.
package observe

import (
	"strings"
	"unicode/utf8"
)

// Kind says what an observation is.
type Kind string

// The observation kinds.
const (
	KindCall       Kind = "call"
	KindImport     Kind = "import"
	KindLiteral    Kind = "literal"
	KindConstant   Kind = "constant"
	KindConfigKey  Kind = "config-key"
	KindDependency Kind = "dependency"
	KindPEM        Kind = "pem"
	// KindReference is a knowledge-listed non-call library symbol use
	// (such as crypto.SHA256 in Go or ml_kem::MlKem768 in Rust).
	KindReference Kind = "reference"
	// KindDefinition and KindAssignment feed the weakness package (wrapper
	// summaries, config lookup); see the package documentation.
	KindDefinition Kind = "definition"
	KindAssignment Kind = "assignment"
)

// The Value of an assignment observation says what kind of binding it is. A
// plain reassignment has an empty Value. Its one argument is the right-hand
// side; it is of kind ArgUnknown when the new value cannot be read (x += y,
// x++, a loop variable) and a null literal for a declaration without a value.
const (
	AssignDeclare = "declare" // a local declaration
	AssignField   = "field"   // the initialiser of a field
	AssignThis    = "this"    // this.name = value
)

// Kinds lists every valid kind in canonical order.
var Kinds = []Kind{KindCall, KindImport, KindLiteral, KindConstant, KindConfigKey, KindDependency, KindPEM, KindReference, KindDefinition, KindAssignment}

// Valid reports whether k is one of the defined kinds.
func (k Kind) Valid() bool { return kindRank(k) >= 0 }

func kindRank(k Kind) int {
	for i, x := range Kinds {
		if x == k {
			return i
		}
	}
	return -1
}

// ArgKind says what a call argument is.
type ArgKind string

// The argument kinds.
const (
	// ArgLiteral is a literal written in the source (string, number, bool, null).
	ArgLiteral ArgKind = "literal"
	// ArgIdentifier is a bare or qualified name such as MODE or Cipher.ENCRYPT_MODE.
	ArgIdentifier ArgKind = "identifier"
	// ArgExpression is anything else the reader parsed but did not fold, such
	// as a concatenation or a nested call.
	ArgExpression ArgKind = "expression"
	// ArgUnknown means the reader could not parse the argument (syntax error,
	// macro, unsupported construct). Value holds the source text if available.
	ArgUnknown ArgKind = "unknown"
)

// Valid reports whether k is one of the defined argument kinds.
func (k ArgKind) Valid() bool {
	switch k {
	case ArgLiteral, ArgIdentifier, ArgExpression, ArgUnknown:
		return true
	}
	return false
}

// LitType is the type of a literal argument.
type LitType string

// The literal types.
const (
	LitString LitType = "string"
	LitNumber LitType = "number"
	LitBool   LitType = "bool"
	LitNull   LitType = "null"
)

// Valid reports whether t is one of the defined literal types.
func (t LitType) Valid() bool {
	switch t {
	case LitString, LitNumber, LitBool, LitNull:
		return true
	}
	return false
}

// Arg is one argument of a call (or one reader-decoded fact on a pem
// observation).
type Arg struct {
	Kind ArgKind `json:"kind"`
	// Value is the literal text without quotes (literal), the name as written
	// (identifier), or the source text clipped by ClipRaw (expression, unknown).
	Value string `json:"value"`
	// LitType is set for literals only; it keeps "1024" (string) apart from 1024 (number).
	LitType LitType `json:"lit_type,omitempty"`
	// Name is the keyword or named-argument label when the language has one
	// (Python mode=..., C# name: ...).
	Name string `json:"name,omitempty"`
	// Resolved is the value a reader folded for an identifier or expression
	// from literals in the same file (a constant, a literal concatenation).
	// Empty when nothing was folded; never a guess.
	Resolved string `json:"resolved,omitempty"`
	// Provenance says where Resolved came from, for example
	// "const MODE at Ciphers.java:9". Required when Resolved is set.
	Provenance string `json:"provenance,omitempty"`
	// Line is the 1-based source line of the argument; 0 means unknown.
	Line int `json:"line,omitempty"`
}

// EnvSetting records a single environment-variable lookup on a constant
// observation, along with its written default and any wrapping helper call.
type EnvSetting struct {
	Var     string `json:"var"`
	Default string `json:"default"`
	Helper  string `json:"helper,omitempty"`
}

// Observation is one thing a reader saw in a file.
type Observation struct {
	Kind Kind `json:"kind"`
	// BindingLang is a reader hint for the scan pipeline when only selected
	// observations in a lexical file can safely reuse another vocabulary.
	BindingLang string `json:"-"`
	// Lang is the language of the file, using the names of the walker and the
	// corpus: go, python, java, c, cpp, javascript, typescript, rust, csharp,
	// config, manifest, pem.
	Lang string `json:"lang"`
	// File is the repo-relative path with forward slashes.
	File string `json:"file"`
	Line int    `json:"line"`
	// Col is the 1-based byte column; 0 means unknown.
	Col int `json:"col,omitempty"`
	// Function is the innermost enclosing named function or method, or "".
	Function string `json:"function,omitempty"`
	// Class is the innermost enclosing class, qualified by its outer classes
	// ("Outer.Inner"), or "" outside any class. Go has no classes: it reports
	// the receiver type of a method. For a definition it is the class the
	// definition sits in.
	Class  string      `json:"class,omitempty"`
	Symbol string      `json:"symbol,omitempty"`
	Args   []Arg       `json:"args,omitempty"`
	Value  string      `json:"value,omitempty"`
	Env    *EnvSetting `json:"env,omitempty"`
	// Raw is the clipped source text of the construct, for display and for
	// "unknown, here is the expression" reports.
	Raw string `json:"raw,omitempty"`
	// Via, Group and MaxConfidence are set by the weakness package, never by a
	// reader (see the package documentation).
	Via           string `json:"via,omitempty"`
	Group         string `json:"group,omitempty"`
	MaxConfidence string `json:"max_confidence,omitempty"`
	// Trace is built by resolution, not by readers. It omits source values.
	Trace []TraceStep `json:"trace,omitempty"`
}

// ConfigListPrefix marks the observation of one item of a list of algorithm
// names in a config file; the key says what the list is.
const ConfigListPrefix = "list."

// ClipRaw collapses runs of whitespace to one space and cuts s to at most
// MaxRaw bytes on a rune boundary, adding "..." when it cut. The result is
// always valid UTF-8.
func ClipRaw(s string) string {
	s = strings.Join(strings.Fields(Sanitize(s)), " ")
	if len(s) <= MaxRaw {
		return s
	}
	cut := MaxRaw
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// Sanitize returns s with invalid UTF-8 replaced by U+FFFD so that
// observations always serialise to valid JSON.
func Sanitize(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "�")
}

// EnvMatch is a setting backed by an environment variable, found where the
// setting is defined (possibly in another file) and shared by the stages that
// resolve it and the stages that report it.
type EnvMatch struct {
	Name    string
	Var     string
	Default string
	Helper  string
	File    string
	Line    int
}
