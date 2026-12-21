package gitscan

import (
	"context"
	"encoding/base64"
	"os/exec"
	"regexp"
	"strings"
)

// Auth is a login for github.com. It exists only in memory, for the one git
// process it is given to; it is never written to a file, a URL or an argument.
type Auth struct {
	User   string
	Secret string
}

// TokenAuth makes an Auth from a personal access token.
func TokenAuth(token string) Auth { return Auth{User: "x-access-token", Secret: token} }

var tokenRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// ValidToken reports whether s has the shape of a GitHub token: plain letters,
// digits, underscore, dot or dash, of a sensible length.
func ValidToken(s string) bool {
	return len(s) >= tokenMinLen && len(s) <= tokenMaxLen && tokenRe.MatchString(s)
}

// header is the value of the Authorization header git sends.
func (a Auth) header() string {
	return "AUTHORIZATION: basic " + base64.StdEncoding.EncodeToString([]byte(a.User+":"+a.Secret))
}

// env passes the login to one git process as configuration in its
// environment (GIT_CONFIG_COUNT and friends): not in argv, not in a file, and
// only for github.com.
func (a *Auth) env() []string {
	if a == nil {
		return nil
	}
	return []string{
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.https://" + githubHost + "/.extraheader",
		"GIT_CONFIG_VALUE_0=" + a.header(),
	}
}

// redact removes the login from text before it can be shown.
func (a *Auth) redact(s string) string {
	if a == nil || a.Secret == "" {
		return s
	}
	for _, v := range []string{a.header(), base64.StdEncoding.EncodeToString([]byte(a.User + ":" + a.Secret)), a.Secret} {
		s = strings.ReplaceAll(s, v, "***")
	}
	return s
}

// CredentialSource finds a login the user already has.
type CredentialSource struct {
	Name string // how the app names it: "your saved git login"
	Get  func(ctx context.Context) (Auth, bool)
}

// DefaultSources are the user's own git credentials, then the GitHub CLI.
func DefaultSources(gitPath string) []CredentialSource {
	return []CredentialSource{
		{Name: "your saved git login", Get: func(ctx context.Context) (Auth, bool) { return gitCredential(ctx, gitPath) }},
		{Name: "your GitHub CLI login", Get: ghToken},
	}
}

// gitCredential asks git's credential helpers for a stored github.com login,
// without ever prompting.
func gitCredential(ctx context.Context, gitPath string) (Auth, bool) {
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	in := "protocol=https\nhost=" + githubHost + "\n\n"
	out, err := runGit(ctx, gitPath, "", baseEnv(true), in, []string{"credential", "fill"})
	if err != nil || out.Code != 0 {
		return Auth{}, false
	}
	var a Auth
	for _, l := range strings.Split(out.Stdout, "\n") {
		k, v, ok := strings.Cut(strings.TrimRight(l, "\r"), "=")
		if !ok {
			continue
		}
		switch {
		case k == "username":
			a.User = v
		case strings.HasPrefix(k, "pass"): // git's credential protocol key for the secret
			a.Secret = v
		}
	}
	if a.User == "" || a.Secret == "" {
		return Auth{}, false
	}
	return a, true
}

// ghToken asks the GitHub CLI for its token, if it is installed and logged in.
func ghToken(ctx context.Context) (Auth, bool) {
	gh, err := exec.LookPath("gh")
	if err != nil {
		return Auth{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, gh, "auth", "token", "--hostname", githubHost)
	b, err := cmd.Output()
	if err != nil {
		return Auth{}, false
	}
	tok := strings.TrimSpace(string(b))
	if !ValidToken(tok) {
		return Auth{}, false
	}
	return TokenAuth(tok), true
}
