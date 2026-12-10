package verify

import (
	"path"
	"strings"

	"encrypinv/internal/core/finding"
)

// ProveCommand returns the exact `encryp prove` command line that would try to
// prove function in path, or "" when no honest command line exists.
//
// The format follows the proof engine's CLI (cmd/encryp/math.go, proveCommand):
//
//	encryp prove --file <source> --func <function>
//
// --file takes a .go, .py or .ll file; the language follows from the extension.
// For Go the engine proves the whole package the file sits in. Without a Z3
// solver only structural checks are possible (add --z3 <exe> to enable the
// rest); this helper does not guess where Z3 is installed.
//
// "" is returned for C and C++ (the engine reads LLVM IR text, so a .c file
// must first be compiled to a .ll file: see ProveHint), for any other
// extension, and when path or function holds a character that cannot be
// quoted the same way in POSIX shells, PowerShell and cmd.exe.
func ProveCommand(srcPath, function string) string {
	if _, ok := LanguageOf(srcPath); !ok || function == "" {
		return ""
	}
	p, ok1 := shellWord(srcPath)
	fn, ok2 := shellWord(function)
	if !ok1 || !ok2 {
		return ""
	}
	return "encryp prove --file " + p + " --func " + fn
}

// ProveCommandWithEvidence is ProveCommand plus `--evidence-dir <dir>`, so the
// proof lands in a directory that `scan --evidence-dir` can read.
func ProveCommandWithEvidence(srcPath, function, evidenceDir string) string {
	c := ProveCommand(srcPath, function)
	if c == "" {
		return ""
	}
	d, ok := shellWord(evidenceDir)
	if !ok || evidenceDir == "" {
		return ""
	}
	return c + " --evidence-dir " + d
}

// Hint is what a report shows next to a handwritten-implementation candidate.
type Hint struct {
	// Command is the exact command line, or "" when none applies.
	Command string
	// Note explains a missing Command, or adds a prerequisite.
	Note string
}

// ProveHint says how a user could get "verified" evidence for f. It returns
// ok=false when f is not a candidate: only resolved findings at the
// "implemented" level that name an algorithm and a function qualify (a library
// call is nominated by its API and has no implementation to prove).
func ProveHint(f finding.Finding) (Hint, bool) {
	if f.Status != finding.StatusResolved || f.Evidence != "implemented" || f.Algorithm == "" || f.Function == "" || f.IsSignal() {
		return Hint{}, false
	}
	switch strings.ToLower(path.Ext(f.File)) {
	case ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp":
		return Hint{Note: "the proof engine reads LLVM IR text, not C: compile this file to a .ll file (clang or zig cc with -S -emit-llvm -fno-discard-value-names), then run: encryp prove --file <file>.ll --func " + f.Function + ". The proof covers that .ll file, so a scan of the C source does not become verified by it."}, true
	}
	if c := ProveCommand(f.File, f.Function); c != "" {
		return Hint{Command: c}, true
	}
	if _, ok := LanguageOf(f.File); !ok {
		return Hint{Note: "the proof engine has no front end for this file type"}, true
	}
	return Hint{Note: "the path or function name contains a character that cannot be quoted safely; run encryp prove by hand"}, true
}

// shellWord returns s as one command-line word that means the same in POSIX
// shells, PowerShell and cmd.exe, or ok=false when no such quoting exists.
func shellWord(s string) (string, bool) {
	if s == "" {
		return "", false
	}
	plain := true
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case strings.ContainsRune("_-./:+=", r):
		case strings.ContainsRune(" ()*[]&;#~{}<>|?^@,", r), r >= 0x80:
			plain = false // needs double quotes
		default: // control characters, quotes, backslash, $, backtick, ! (history), % (cmd.exe)
			return "", false
		}
	}
	if s[0] == '-' {
		return "", false // would read as a flag
	}
	if plain {
		return s, true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return "", false
		}
	}
	return `"` + s + `"`, true
}
