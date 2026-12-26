package feedback_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"encrypinv/internal/commands"
)

type cmdResult struct {
	code        int
	stdout, err string
}

func runCmd(t *testing.T, env map[string]string, stdin string, args ...string) cmdResult {
	t.Helper()
	var out, errb bytes.Buffer
	e := &commands.Env{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errb,
		Getenv: func(k string) string { return env[k] },
	}
	code := commands.Run(context.Background(), append([]string{"feedback"}, args...), e)
	return cmdResult{code, out.String(), errb.String()}
}

func TestCommandExitCodes(t *testing.T) {
	t.Parallel()
	srv := newServer(t, 20, nil)
	env := map[string]string{"ENCRYP_FEEDBACK_URL": srv.URL}

	// Usage errors: exit 2, nothing sent.
	for name, args := range map[string][]string{
		"no flags, no terminal": {},
		"rating without yes":    {"--rating", "good"},
		"yes without rating":    {"--yes"},
		"unknown rating":        {"--rating", "great", "--yes"},
		"comment too long":      {"--rating", "good", "--yes", "--comment", strings.Repeat("x", 1001)},
		"stray argument":        {"--rating", "good", "--yes", "extra"},
		"unknown flag":          {"--version-please"},
		"delete bad receipt":    {"--delete", "abc", "--yes"},
		"delete with rating":    {"--delete", testReceipt, "--rating", "good", "--yes"},
		"delete without yes":    {"--delete", testReceipt},
	} {
		if got := runCmd(t, env, "y\n", args...); got.code != commands.ExitUsage {
			t.Errorf("%s: exit %d, want 2\nstderr: %s", name, got.code, got.err)
		}
	}
	if n := len(srv.requests()); n != 0 {
		t.Fatalf("%d requests after usage errors, want 0", n)
	}

	// Success with the real default proof-of-work difficulty.
	got := runCmd(t, env, "", "--rating", "good", "--comment", "  works well  ", "--yes")
	if got.code != commands.ExitOK {
		t.Fatalf("exit %d\nstderr: %s", got.code, got.err)
	}
	if !strings.Contains(got.stdout, "Thank you for the review.") || !strings.Contains(got.stdout, testReceipt) {
		t.Fatalf("stdout = %q", got.stdout)
	}
	reqs := srv.requests()
	if len(reqs) != 1 || string(reqs[0].Body) != `{"rating":"good","comment":"works well"}` {
		t.Fatalf("requests = %+v", reqs)
	}
	if !bytes.Equal(previewBody(t, got.err), reqs[0].Body) {
		t.Fatal("preview differs from the bytes sent")
	}

	// Deletion: found, then not found (exit 1).
	if got := runCmd(t, env, "", "--delete", testReceipt, "--yes"); got.code != commands.ExitOK {
		t.Fatalf("delete: exit %d\n%s", got.code, got.err)
	}
	if got := runCmd(t, env, "", "--delete", strings.Repeat("e", 32), "--yes"); got.code != commands.ExitFindings {
		t.Fatalf("delete missing: exit %d, want 1\n%s", got.code, got.err)
	}
}

func TestCommandPlaceholderEndpointFailsHonestlyWithRealLink(t *testing.T) {
	t.Parallel()
	got := runCmd(t, nil, "", "--rating", "okay", "--yes")
	if got.code != commands.ExitRuntime {
		t.Fatalf("exit %d, want 3", got.code)
	}
	if !strings.Contains(got.err, "Feedback is not set up in this build") {
		t.Fatalf("stderr does not say that feedback is not set up:\n%s", got.err)
	}
	if !strings.Contains(got.err, "https://github.com/encrypp/encrypScanner/issues") {
		t.Fatalf("stderr lacks the fallback link:\n%s", got.err)
	}
	for _, bad := range []string{"OWNER/REPO", ".invalid"} {
		if strings.Contains(got.err, bad) {
			t.Fatalf("a placeholder (%s) was printed:\n%s", bad, got.err)
		}
	}
}

func TestCommandHelp(t *testing.T) {
	t.Parallel()
	var out, errb bytes.Buffer
	e := &commands.Env{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" }}
	if code := commands.Run(context.Background(), []string{"feedback", "--help"}, e); code != commands.ExitOK {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"--rating", "--comment", "--yes", "--delete", "1000"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("help lacks %q", want)
		}
	}
}
