package gitscan

import "strings"

// Kind says what went wrong, so the app can react (for example ask for a token).
type Kind int

const (
	KindFailed       Kind = iota // git failed for a reason that is shown as is
	KindInvalid                  // the link is not an accepted GitHub link
	KindNoGit                    // git is not installed
	KindNotFound                 // no such repository (or branch), or no access
	KindAuthRequired             // the repository needs a login
	KindAuthRejected             // a login or token was given and GitHub refused it
	KindNetwork                  // GitHub could not be reached
	KindTooLarge                 // the clone passed the size limit
	KindTimeout                  // the check or the clone took too long
)

// Error is every failure of a link scan. Msg is written for the person using
// the app and never contains a token.
type Error struct {
	Kind Kind
	Msg  string
	Err  error
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Err }

// ErrGitMissing text, shown when git is not installed.
const gitMissingMsg = "Git is needed to scan a link; install it from git-scm.com"

// lastLine returns the last non-empty line of s.
func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	for i := len(l) - 1; i >= 0; i-- {
		if t := strings.TrimSpace(l[i]); t != "" {
			return t
		}
	}
	return ""
}
