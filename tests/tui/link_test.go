package tui_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/gitscan"
	"encrypinv/internal/tui"
)

const testToken = "ghp_TOPSECRETtoken0123456789abcdefgh"

// toLinkScreen opens Scan, then the GitHub link choice.
func toLinkScreen(m *tui.Model) { press(m, "enter", "down", "enter") }

func typeText(m *tui.Model, s string) {
	_, _ = m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)})
}

func TestSourceScreenOffersFolderAndLink(t *testing.T) {
	m, _ := newModel(t, &fake{})
	press(m, "enter")
	mustContain(t, m, "What do you want to scan?", "Folder on this computer", "GitHub link")
	press(m, "esc")
	mustContain(t, m, "History", "Settings")
	toLinkScreen(m)
	mustContain(t, m, "Enter a GitHub repository URL", "Repository URL")
	press(m, "esc")
	mustContain(t, m, "Folder on this computer")
}

func TestLinkHintIsLive(t *testing.T) {
	for _, tc := range []struct{ typed, want string }{
		{"https://github.com/jpadilla/pyjwt", "[ok] Repository URL recognized"},
		{"https://github.com/o/r/tree/dev", "branch: dev"},
		{"https://gitlab.com/o/r", "only github.com links are accepted"},
		{"https://github.com/o/r --upload-pack=x", "space or a control character"},
		{"git@github.com:o/r.git", "must start with https://github.com/"},
		{"https://user:pw@github.com/o/r", "must not contain a user name"},
	} {
		m, _ := newModel(t, &fake{})
		toLinkScreen(m)
		typeText(m, tc.typed)
		mustContain(t, m, tc.want)
	}
}

func TestInvalidLinkIsNotScanned(t *testing.T) {
	be := &fake{}
	m, _ := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://example.com/o/r")
	press(m, "enter")
	mustContain(t, m, "only github.com links are accepted")
	if len(be.links) != 0 {
		t.Fatal("an invalid link reached the backend")
	}
}

func TestPastedNewlineDoesNotSubmit(t *testing.T) {
	be := &fake{}
	m, _ := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/o/rr\n")
	if len(be.links) != 0 {
		t.Fatal("a pasted newline started a scan")
	}
	mustContain(t, m, "[ok] Repository URL recognized", "[root] o/rr ")
	press(m, "backspace")
	mustContain(t, m, "[root] o/r ")
	press(m, "ctrl+u")
	mustContain(t, m, "Enter a GitHub repository URL")
}

func TestLinkScanShowsRepositoryAndSavesReports(t *testing.T) {
	be := &fake{}
	m, st := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/jpadilla/pyjwt")
	press(m, "enter")
	mustContain(t, m, "Scan complete", "Repository", "jpadilla/pyjwt", "5", "See full report")
	if len(be.links) != 1 || be.links[0].URL != "https://github.com/jpadilla/pyjwt" || be.links[0].Token != "" {
		t.Fatalf("requests = %+v", be.links)
	}
	// report files are named after the repository and live in the report folder
	name := filepath.Base(be.linkBase[0])
	if !strings.HasPrefix(name, "pyjwt-") {
		t.Errorf("report name %q does not use the repository name", name)
	}
	if filepath.Dir(be.linkBase[0]) != st.Settings().ReportDir {
		t.Errorf("report folder = %q", filepath.Dir(be.linkBase[0]))
	}
	h := st.History()
	if len(h) != 1 || h[0].Folder != "jpadilla/pyjwt" || h[0].Kind != tui.KindGitHub || h[0].Status != "done" {
		t.Fatalf("history = %+v", h)
	}
	press(m, "right", "enter") // Menu
	press(m, "down", "enter")  // History
	mustContain(t, m, "jpadilla/pyjwt")
}

func TestProgressLineNamesTheStage(t *testing.T) {
	be := &fake{block: make(chan struct{})}
	m, _ := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/o/r")
	_, cmd := m.Update(keyMsg("enter"))
	done := make(chan struct{})
	go func() { feed(m, cmd); close(done) }()
	time.Sleep(100 * time.Millisecond)
	mustContain(t, m, "Cloning", "o/r", "Cancel")
	close(be.block)
	<-done
	mustContain(t, m, "Scan complete")
}

func TestCancelDuringLinkScan(t *testing.T) {
	be := &fake{block: make(chan struct{})}
	m, st := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/o/r")
	_, cmd := m.Update(keyMsg("enter"))
	done := make(chan struct{})
	go func() { feed(m, cmd); close(done) }()
	time.Sleep(100 * time.Millisecond)
	_, _ = m.Update(keyMsg("esc"))
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("cancel did not stop the link scan")
	}
	mustContain(t, m, "Scan cancelled", "Nothing was saved")
	if h := st.History(); len(h) != 1 || h[0].Status != "cancelled" || h[0].Kind != tui.KindGitHub {
		t.Fatalf("history = %+v", h)
	}
}

func TestPrivateRepositoryAsksForAMaskedTokenAndNeverKeepsIt(t *testing.T) {
	be := &fake{}
	be.linkErr = func(r tui.LinkRequest) error {
		if r.Token == "" {
			return &tui.AuthNeededError{Msg: "o/r is private, or the link is wrong. If you have access to it, sign in with a token."}
		}
		return nil
	}
	m, st := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/o/r")
	press(m, "enter")
	mustContain(t, m, "is private", "Access token (hidden)")
	if h := st.History(); len(h) != 0 {
		t.Fatalf("a request for a token was recorded as a run: %+v", h)
	}

	// a malformed token is refused on the spot
	typeText(m, "short")
	press(m, "enter")
	mustContain(t, m, "does not look like a GitHub token")
	if len(be.links) != 1 {
		t.Fatal("a malformed token was sent to the backend")
	}
	press(m, "ctrl+u")

	typeText(m, testToken)
	v := screen(m)
	if strings.Contains(v, testToken) || strings.Contains(v, "TOPSECRET") {
		t.Fatalf("the token is shown on screen:\n%s", v)
	}
	if !strings.Contains(v, strings.Repeat("•", len(testToken))) {
		t.Fatalf("the token box is not masked:\n%s", v)
	}
	press(m, "enter")
	mustContain(t, m, "Scan complete")
	if len(be.links) != 2 || be.links[1].Token != testToken {
		t.Fatalf("requests = %+v", be.links)
	}
	if strings.Contains(screen(m), "TOPSECRET") {
		t.Fatal("token on the result screen")
	}

	// nothing the app keeps contains the token
	var found []string
	_ = filepath.WalkDir(filepath.Dir(st.Dir), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "TOPSECRET") {
				found = append(found, p)
			}
		}
		return nil
	})
	if len(found) != 0 {
		t.Fatalf("token written to disk: %v", found)
	}
}

func TestRejectedTokenAsksAgain(t *testing.T) {
	calls := 0
	be := &fake{linkErr: func(r tui.LinkRequest) error {
		calls++
		return &tui.AuthNeededError{Rejected: r.Token != "", Msg: "GitHub did not accept that login for o/r."}
	}}
	m, st := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/o/r")
	press(m, "enter")
	typeText(m, testToken)
	press(m, "enter")
	mustContain(t, m, "GitHub did not accept that login", "Access token (hidden)")
	if strings.Contains(screen(m), "TOPSECRET") {
		t.Fatal("token shown after a rejection")
	}
	if calls != 2 || len(st.History()) != 0 {
		t.Fatalf("calls = %d, history = %+v", calls, st.History())
	}
	press(m, "esc") // back to the link box, link kept
	mustContain(t, m, "[ok] Repository URL recognized", "[root] o/r ")
}

func TestFailureShowsAPlainMessage(t *testing.T) {
	be := &fake{linkErr: func(tui.LinkRequest) error {
		return &gitscan.Error{Kind: gitscan.KindNoGit, Msg: "Git is needed to scan a link; install it from git-scm.com"}
	}}
	m, st := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/o/r")
	press(m, "enter")
	mustContain(t, m, "Scan failed", "install it from git-scm.com")
	if h := st.History(); len(h) != 1 || h[0].Status != "failed" {
		t.Fatalf("history = %+v", h)
	}
}

func TestEscFromTokenBoxClearsIt(t *testing.T) {
	be := &fake{linkErr: func(tui.LinkRequest) error { return &tui.AuthNeededError{Msg: "private"} }}
	m, _ := newModel(t, be)
	toLinkScreen(m)
	typeText(m, "https://github.com/o/r")
	press(m, "enter")
	typeText(m, testToken)
	press(m, "esc")
	press(m, "enter") // submit the link again
	mustContain(t, m, "Access token (hidden)")
	if strings.Contains(screen(m), "•") {
		t.Fatal("the token box kept text after leaving it")
	}
}

// ---- the real backend, against a local repository ----

func localBare(t *testing.T) (*gitscan.Cloner, string) {
	t.Helper()
	if _, err := lookGit(); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	bare, work := filepath.Join(root, "remote.git"), filepath.Join(root, "work")
	for _, d := range []string{bare, work} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, bare, "init", "--bare", "-b", "main")
	runGit(t, work, "init", "-b", "main")
	src := "import hashlib\n\ndef digest(b):\n    return hashlib.md5(b).hexdigest()\n"
	if err := os.WriteFile(filepath.Join(work, "app.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, work, "add", "-A")
	runGit(t, work, "commit", "-m", "one")
	runGit(t, work, "push", bare, "main")
	clones := filepath.Join(t.TempDir(), "clones")
	url := "file:///" + strings.TrimPrefix(filepath.ToSlash(bare), "/")
	return &gitscan.Cloner{ClonesDir: clones, RemoteURL: func(gitscan.Repo) string { return url }, AllowFileProtocol: true}, clones
}

func TestRealLinkScanEndToEnd(t *testing.T) {
	cl, clones := localBare(t)
	t.Setenv("ENCRYP_CACHE_DIR", t.TempDir())
	t.Setenv("ENCRYP_CONFIG_DIR", t.TempDir())
	base := filepath.Join(t.TempDir(), "out", "proj-1")
	prog := &tui.Progress{}
	r, err := (tui.CLI{Version: "test", Cloner: cl}).ScanLink(context.Background(), tui.LinkRequest{URL: "https://github.com/owner/proj"}, base, prog)
	if err != nil {
		t.Fatal(err)
	}
	if r.Real < 1 || r.FilesRead < 1 {
		t.Fatalf("metrics %+v", r)
	}
	if prog.Get() != "Scanning" {
		t.Errorf("last stage = %q", prog.Get())
	}
	for _, p := range []string{r.JSONPath, r.TextPath, r.CSVPath, r.MDPath} {
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 {
			t.Fatalf("report %s: %v", p, err)
		}
		// no absolute or temporary path of the clone in any report
		for _, bad := range []string{clones, filepath.ToSlash(clones), "clones"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s contains %q", filepath.Base(p), bad)
			}
		}
	}
	// the temporary copy is gone
	if ents, _ := os.ReadDir(clones); len(ents) != 0 {
		t.Errorf("%d clone folders left", len(ents))
	}
	// a repository that cannot be reached fails with a plain message and no files
	bad := &gitscan.Cloner{ClonesDir: clones, RemoteURL: func(gitscan.Repo) string { return "file:///nope/nothing.git" }, AllowFileProtocol: true}
	_, err = (tui.CLI{Cloner: bad}).ScanLink(context.Background(), tui.LinkRequest{URL: "https://github.com/owner/proj"}, filepath.Join(t.TempDir(), "x"), nil)
	if err == nil {
		t.Fatal("an unreachable repository should fail")
	}
	if ents, _ := os.ReadDir(clones); len(ents) != 0 {
		t.Errorf("%d clone folders left after a failure", len(ents))
	}
	// a cancelled scan reports cancellation
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := (tui.CLI{Cloner: cl}).ScanLink(ctx, tui.LinkRequest{URL: "https://github.com/owner/proj"}, filepath.Join(t.TempDir(), "c"), nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled: %v", err)
	}
}
