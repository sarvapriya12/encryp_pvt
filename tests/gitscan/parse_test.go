package gitscan_test

import (
	"errors"
	"strings"
	"testing"

	"encrypinv/internal/gitscan"
)

func TestParseURL(t *testing.T) {
	t.Parallel()
	good := []struct {
		in   string
		want gitscan.Repo
	}{
		{"https://github.com/jpadilla/pyjwt", gitscan.Repo{Owner: "jpadilla", Name: "pyjwt"}},
		{"https://github.com/jpadilla/pyjwt.git", gitscan.Repo{Owner: "jpadilla", Name: "pyjwt"}},
		{"https://github.com/jpadilla/pyjwt/", gitscan.Repo{Owner: "jpadilla", Name: "pyjwt"}},
		{"  https://github.com/jpadilla/pyjwt \n", gitscan.Repo{Owner: "jpadilla", Name: "pyjwt"}},
		{"https://GitHub.com/jpadilla/pyjwt", gitscan.Repo{Owner: "jpadilla", Name: "pyjwt"}},
		{"HTTPS://github.com/jpadilla/pyjwt", gitscan.Repo{Owner: "jpadilla", Name: "pyjwt"}},
		{"https://www.github.com/jpadilla/pyjwt", gitscan.Repo{Owner: "jpadilla", Name: "pyjwt"}},
		{"https://github.com/a-b/c_d.e", gitscan.Repo{Owner: "a-b", Name: "c_d.e"}},
		{"https://github.com/o/r/tree/x", gitscan.Repo{Owner: "o", Name: "r", Branch: "x"}},
		{"https://github.com/o/r/tree/release/1.x/", gitscan.Repo{Owner: "o", Name: "r", Branch: "release/1.x"}},
		{"https://github.com/o/r.git/tree/dev", gitscan.Repo{Owner: "o", Name: "r", Branch: "dev"}},
	}
	for _, c := range good {
		got, err := gitscan.ParseURL(c.in)
		if err != nil || got != c.want {
			t.Errorf("ParseURL(%q) = %+v, %v; want %+v", c.in, got, err, c.want)
		}
	}

	bad := map[string]string{
		"empty":                "",
		"spaces only":          "   ",
		"other host":           "https://gitlab.com/o/r",
		"lookalike host":       "https://github.com.evil.example/o/r",
		"subdomain":            "https://gist.github.com/o/r",
		"suffix host":          "https://evilgithub.com/o/r",
		"http":                 "http://github.com/o/r",
		"ssh":                  "git@github.com:o/r.git",
		"ssh url":              "ssh://git@github.com/o/r",
		"git scheme":           "git://github.com/o/r",
		"file scheme":          "file:///etc/passwd",
		"ext transport":        "ext::sh -c touch% /tmp/x",
		"no scheme":            "github.com/o/r",
		"userinfo":             "https://user:pw@github.com/o/r",
		"user only":            "https://user@github.com/o/r",
		"port":                 "https://github.com:8443/o/r",
		"port 443":             "https://github.com:443/o/r",
		"query":                "https://github.com/o/r?x=1",
		"empty query":          "https://github.com/o/r?",
		"fragment":             "https://github.com/o/r#readme",
		"dotdot repo":          "https://github.com/o/..",
		"dotdot owner":         "https://github.com/../r",
		"dotdot inside":        "https://github.com/o/a..b",
		"dot repo":             "https://github.com/o/.",
		"dotdot path":          "https://github.com/o/r/../x",
		"leading dash owner":   "https://github.com/-o/r",
		"leading dash repo":    "https://github.com/o/--upload-pack=touch",
		"option as repo":       "https://github.com/o/-x",
		"upload pack":          "--upload-pack=touch /tmp/pwned",
		"upload pack in url":   "https://github.com/o/r --upload-pack=x",
		"option as url":        "-c core.sshCommand=calc",
		"space inside":         "https://github.com/o/my repo",
		"tab":                  "https://github.com/o/r\tx",
		"newline inside":       "https://github.com/o/r\n--x",
		"backslash":            "https://github.com/o\\r",
		"percent":              "https://github.com/o/r%2e%2e",
		"cyrillic o":           "https://github.com/оwner/repo",
		"cyrillic host":        "https://gіthub.com/o/r",
		"fullwidth slash":      "https://github.com／o/r",
		"unicode repo":         "https://github.com/o/ré",
		"only owner":           "https://github.com/o",
		"no path":              "https://github.com",
		"extra path":           "https://github.com/o/r/issues",
		"tree without branch":  "https://github.com/o/r/tree/",
		"branch dotdot":        "https://github.com/o/r/tree/a/../b",
		"branch dash":          "https://github.com/o/r/tree/-x",
		"branch double slash":  "https://github.com/o/r/tree/a//b",
		"branch lock":          "https://github.com/o/r/tree/x.lock",
		"owner too long":       "https://github.com/" + strings.Repeat("a", 40) + "/r",
		"repo too long":        "https://github.com/o/" + strings.Repeat("a", 101),
		"null byte":            "https://github.com/o/r\x00",
		"empty owner":          "https://github.com//r",
		"scheme only":          "https://",
		"javascript":           "javascript:alert(1)",
		"data":                 "data:text/plain,x",
		"double scheme":        "https://https://github.com/o/r",
		"at in host":           "https://github.com@evil.example/o/r",
		"github in userinfo":   "https://github.com:x@evil.example/o/r",
		"ipv6 host":            "https://[::1]/o/r",
		"dot owner only":       "https://github.com/./r",
		"git suffix only repo": "https://github.com/o/.git",
	}
	for name, in := range bad {
		_, err := gitscan.ParseURL(in)
		if err == nil {
			t.Errorf("%s: ParseURL(%q) accepted a bad link", name, in)
		} else if !errors.Is(err, gitscan.ErrBadLink) {
			t.Errorf("%s: error %v does not wrap ErrBadLink", name, err)
		}
	}
}

func TestCloneURLIsRebuilt(t *testing.T) {
	t.Parallel()
	r, err := gitscan.ParseURL("HTTPS://WWW.GitHub.com/Owner/Repo.git/tree/dev")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.CloneURL(); got != "https://github.com/Owner/Repo.git" {
		t.Fatalf("CloneURL = %q", got)
	}
	if r.Display() != "Owner/Repo" {
		t.Fatalf("Display = %q", r.Display())
	}
}

func TestValidToken(t *testing.T) {
	t.Parallel()
	for tok, want := range map[string]bool{
		"ghp_abcdefghijklmnopqrstuvwxyz0123456789": true,
		"github_pat_11AAAA_bbbbCCCC":               true,
		"short":                                    false,
		"has space in it 123456":                   false,
		"new\nline12345678":                        false,
		"":                                         false,
		"semi;colon12345":                          false,
		strings.Repeat("a", 300):                   false,
	} {
		if got := gitscan.ValidToken(tok); got != want {
			t.Errorf("ValidToken(%q) = %v, want %v", tok, got, want)
		}
	}
}
