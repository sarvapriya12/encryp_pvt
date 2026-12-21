// Package gitscan checks a GitHub repository link and clones the repository
// into a folder of its own so it can be scanned like any other folder.
//
// Git is run as an external program with an argument list, never through a
// shell, and the repository's own contents are never run. This package does
// not use the network itself, so it needs no network library.
package gitscan

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Repo is a parsed GitHub repository link.
type Repo struct {
	Owner  string
	Name   string
	Branch string // empty means the repository's default branch
}

// Display is the short form shown to people and kept in the history.
func (r Repo) Display() string { return r.Owner + "/" + r.Name }

// CloneURL is the address git is given. It is rebuilt from the parts, never
// copied from what the user typed.
func (r Repo) CloneURL() string {
	return "https://" + githubHost + "/" + r.Owner + "/" + r.Name + ".git"
}

const githubHost = "github.com"

// ErrBadLink is wrapped by every error ParseURL returns.
var ErrBadLink = errors.New("not a GitHub repository link")

var (
	partRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	// path is /owner/repo, then optionally /tree/<branch>, then optionally a slash.
	pathRe   = regexp.MustCompile(`^/([A-Za-z0-9._-]+)/([A-Za-z0-9._-]+)(?:/tree/([A-Za-z0-9._/-]+))?/?$`)
	branchRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrBadLink, fmt.Sprintf(format, a...))
}

// ParseURL accepts only https://github.com/<owner>/<repo>, optionally with
// ".git", a trailing slash or /tree/<branch>, and optionally www.github.com.
// Everything else is refused with a plain reason.
func ParseURL(raw string) (Repo, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return Repo{}, bad("the link is empty")
	}
	for _, r := range s {
		switch {
		case r <= ' ' || r == 0x7f:
			return Repo{}, bad("it contains a space or a control character")
		case r > '~':
			return Repo{}, bad("it contains a character that is not plain ASCII")
		case r == '\\':
			return Repo{}, bad("it contains a backslash")
		case r == '%':
			return Repo{}, bad("it contains an encoded character")
		}
	}
	u, err := url.Parse(s)
	if err != nil {
		if !strings.Contains(s, "://") {
			return Repo{}, bad("it must start with https://github.com/")
		}
		return Repo{}, bad("it cannot be read as a web address")
	}
	if u.Scheme != "https" {
		return Repo{}, bad("it must start with https://github.com/")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return Repo{}, bad("it must not contain a user name or password")
	}
	host := strings.ToLower(u.Host)
	if host != githubHost && host != "www."+githubHost {
		return Repo{}, bad("only github.com links are accepted")
	}
	if u.Port() != "" || strings.Contains(host, ":") {
		return Repo{}, bad("it must not contain a port")
	}
	if u.RawQuery != "" || u.ForceQuery || strings.Contains(s, "?") {
		return Repo{}, bad("it must not contain a query (?...)")
	}
	if u.Fragment != "" || strings.Contains(s, "#") {
		return Repo{}, bad("it must not contain a # part")
	}
	m := pathRe.FindStringSubmatch(u.Path)
	if m == nil {
		return Repo{}, bad("use the form https://github.com/owner/repository")
	}
	owner, name, branch := m[1], m[2], m[3]
	name = strings.TrimSuffix(name, ".git")
	if err := checkPart("owner", owner, ownerMaxLen); err != nil {
		return Repo{}, err
	}
	if err := checkPart("repository", name, repoMaxLen); err != nil {
		return Repo{}, err
	}
	branch = strings.TrimSuffix(branch, "/")
	if branch != "" {
		if err := checkBranch(branch); err != nil {
			return Repo{}, err
		}
	}
	return Repo{Owner: owner, Name: name, Branch: branch}, nil
}

func checkPart(what, v string, max int) error {
	switch {
	case v == "" || !partRe.MatchString(v):
		return bad("the %s name has characters GitHub does not allow", what)
	case len(v) > max:
		return bad("the %s name is too long", what)
	case strings.HasPrefix(v, "-"):
		return bad("the %s name must not start with a dash", what)
	case strings.Trim(v, ".") == "":
		return bad("the %s name is not valid", what)
	case strings.Contains(v, ".."):
		return bad("the %s name must not contain \"..\"", what)
	}
	return nil
}

func checkBranch(b string) error {
	switch {
	case len(b) > branchMaxLen || !branchRe.MatchString(b):
		return bad("the branch name has characters that are not allowed")
	case strings.HasPrefix(b, "-"):
		return bad("the branch name must not start with a dash")
	case strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") || strings.Contains(b, "//"):
		return bad("the branch name is not valid")
	case strings.Contains(b, ".."), strings.HasSuffix(b, ".lock"), strings.HasSuffix(b, "."):
		return bad("the branch name is not valid")
	}
	return nil
}
