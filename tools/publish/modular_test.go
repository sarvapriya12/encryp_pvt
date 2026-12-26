package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// recorder is a fake deployer that writes down what happens, in order.
type recorder struct {
	events *[]string
	err    error
}

func (recorder) name() string { return "the recorder" }
func (recorder) check() error { return nil }
func (r recorder) deploy(a *app, dir string) error {
	*r.events = append(*r.events, "deploy:"+filepath.Base(dir))
	return r.err
}

func TestDeployerIsChosenByTheSetting(t *testing.T) {
	cases := []struct {
		name string
		cfg  config
		want string
		err  bool
	}{
		{"default is pages", config{Project: "p"}, "Cloudflare Pages", false},
		{"pages", config{Deployer: "pages", Project: "p"}, "Cloudflare Pages", false},
		{"worker", config{Deployer: "worker", WorkerName: "w", Zone: "z.com", Routes: []string{"z.com/oss/*"}}, "a Cloudflare Worker", false},
		{"dir", config{Deployer: "dir", DeployDir: "x"}, "a local folder", false},
		{"rehearsal command keeps working", config{DeployCommand: "/opt/x.sh", Rehearsal: true}, "the rehearsal command", false},
		{"a command outside a rehearsal is ignored", config{DeployCommand: "/opt/x.sh", Project: "p"}, "Cloudflare Pages", false},
		{"unknown", config{Deployer: "ftp"}, "", true},
	}
	for _, c := range cases {
		d, err := newDeployer(c.cfg)
		if (err != nil) != c.err {
			t.Errorf("%s: err = %v", c.name, err)
			continue
		}
		if err == nil && d.name() != c.want {
			t.Errorf("%s: deployer = %s, want %s", c.name, d.name(), c.want)
		}
	}
}

func TestEveryDeployerSaysWhatIsMissing(t *testing.T) {
	for name, d := range map[string]deployer{
		"PUBLISH_PROJECT":        pagesDeployer{},
		"PUBLISH_WORKER_NAME":    workerDeployer{zone: "z", routes: []string{"r"}},
		"PUBLISH_ZONE":           workerDeployer{worker: "w", routes: []string{"r"}},
		"no route":               workerDeployer{worker: "w", zone: "z"},
		"PUBLISH_DEPLOY_DIR":     dirDeployer{},
		"PUBLISH_DEPLOY_COMMAND": commandDeployer{},
	} {
		if err := d.check(); err == nil || !strings.Contains(err.Error(), strings.TrimPrefix(name, "no ")) {
			t.Errorf("%s: check() = %v", name, err)
		}
	}
}

func TestWranglerCommandLines(t *testing.T) {
	got := strings.Join(pagesArgs("proj", "/s/site"), " ")
	if !strings.Contains(got, "pages deploy /s/site --project-name proj --branch main") {
		t.Errorf("pages: %s", got)
	}
	if got := strings.Join(workerArgs("/s/edge/wrangler.toml"), " "); !strings.HasSuffix(got, "wrangler@latest deploy --config /s/edge/wrangler.toml") {
		t.Errorf("worker: %s", got)
	}
}

func TestConfigDerivesTheWorkerRoutesFromTheAddress(t *testing.T) {
	get := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	c, err := loadConfig(get(map[string]string{"PUBLISH_BASE_URL": "https://encrypp.com/oss/", "PUBLISH_PROJECT": "encrypp-oss", "PUBLISH_STATE": t.TempDir()}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Base != "https://encrypp.com/oss" || c.StripPrefix != "/oss" || len(c.Routes) != 1 || c.Routes[0] != "encrypp.com/oss/*" || c.WorkerName != "encrypp-oss" {
		t.Errorf("derived: base=%q prefix=%q routes=%v worker=%q", c.Base, c.StripPrefix, c.Routes, c.WorkerName)
	}
	c, err = loadConfig(get(map[string]string{"PUBLISH_BASE_URL": "https://oss.encrypp.com", "PUBLISH_STATE": t.TempDir(),
		"PUBLISH_WORKER_ROUTES": "encrypp.com/oss/*, oss.encrypp.com/*", "PUBLISH_WORKER_STRIP_PREFIX": "/oss"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Routes) != 2 || c.Routes[1] != "oss.encrypp.com/*" || c.StripPrefix != "/oss" {
		t.Errorf("explicit: routes=%v prefix=%q", c.Routes, c.StripPrefix)
	}
}

func TestEdgeTemplateIsFilledAndRefusesInjection(t *testing.T) {
	tmpl, err := os.ReadFile(filepath.Join("..", "..", "deploy", "edge", "wrangler.toml"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := renderEdge(string(tmpl), edgeParams{Name: "encrypp-oss", Assets: "/state/staging", Zone: "encrypp.com", Prefix: "/oss",
		Routes: []string{"encrypp.com/oss/*", "oss.encrypp.com/*"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`name = "encrypp-oss"`, `directory = "/state/staging"`, `STRIP_PREFIX = "/oss"`,
		`{ pattern = "encrypp.com/oss/*", zone_name = "encrypp.com" }, { pattern = "oss.encrypp.com/*", zone_name = "encrypp.com" }`} {
		if !strings.Contains(out, want) {
			t.Errorf("the rendered config lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "__") {
		t.Errorf("a placeholder is left:\n%s", out)
	}
	if _, err := renderEdge(string(tmpl), edgeParams{Name: `x"\nroutes=[]`, Zone: "z", Assets: "/a"}); err == nil {
		t.Error("a value that could change the TOML must be refused")
	}
}

func TestPublishFolderWritesTheCommitFilesLastAndRemovesStaleFiles(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	for _, f := range []string{"release.json", "SHA256SUMS", "data/manifest.json", "data/knowledge-1.json", "encrypp_linux_amd64.tar.gz", "install.sh"} {
		os.MkdirAll(filepath.Dir(filepath.Join(src, f)), 0o755)
		os.WriteFile(filepath.Join(src, f), []byte(f), 0o644)
	}
	os.WriteFile(filepath.Join(dst, "old.txt"), []byte("stale"), 0o644)
	order, err := publishFolder(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if len(order) != 6 {
		t.Fatalf("order = %v", order)
	}
	for i, f := range order {
		if isCommitFile(f) != (i >= 3) {
			t.Errorf("file %d is %s: commit files must be the last three, order = %v", i, f, order)
		}
	}
	if _, err := os.Stat(filepath.Join(dst, "old.txt")); err == nil {
		t.Error("a file the new site does not have must be removed")
	}
	if b, _ := os.ReadFile(filepath.Join(dst, "data", "manifest.json")); string(b) != "data/manifest.json" {
		t.Errorf("manifest not copied: %q", b)
	}
}

// For every deployer, ship keeps the same order: only a verified folder is deployed,
// then the live check, then the update test, then the copy for rollback.
func TestShipKeepsOneOrderForEveryDeployer(t *testing.T) {
	for _, kind := range []string{"recorder", "dir"} {
		t.Run(kind, func(t *testing.T) {
			a, staging, _, _ := shipFixture(t)
			a.deployFn = nil
			var events []string
			target := t.TempDir()
			if kind == "recorder" {
				a.deployer = recorder{events: &events}
			} else {
				a.deployer = dirDeployer{target: target}
				os.WriteFile(filepath.Join(staging, "release.json"), []byte("{}"), 0o644)
			}
			err := a.ship(".", "release-0.6.0", staging, "abc", "0.6.0", "s", false,
				func() error { events = append(events, "live-check"); return nil },
				func() error { events = append(events, "update-test"); return nil })
			if err != nil {
				t.Fatal(err)
			}
			got := strings.Join(events, ",")
			if kind == "recorder" && got != "deploy:staging,live-check,update-test" {
				t.Errorf("order = %s", got)
			}
			if kind == "dir" {
				if got != "live-check,update-test" {
					t.Errorf("order = %s", got)
				}
				if _, err := os.Stat(filepath.Join(target, "release.json")); err != nil {
					t.Errorf("the dir deployer did not copy the site: %v", err)
				}
			}
			if _, err := os.Stat(filepath.Join(a.cfg.State, "audit", "release-0.6.0.json")); err != nil {
				t.Errorf("saved last: %v", err)
			}
		})
	}
}

func TestShipRefusesAFolderThatWasNotVerified(t *testing.T) {
	a, staging, _, deployed := shipFixture(t)
	a.verifiedDir = ""
	err := a.ship(".", "release-0.6.0", staging, "abc", "0.6.0", "s", false, func() error { return nil }, nil)
	if err == nil || !strings.Contains(err.Error(), "not passed verification") || len(*deployed) != 0 {
		t.Fatalf("an unverified folder must never be deployed: err=%v deployed=%v", err, *deployed)
	}
	if err := a.verified(staging, errors.New("bad signature")); err == nil || a.verifiedDir != "" {
		t.Error("a failed verification must not mark the folder as verified")
	}
}

func TestAFailedDeployDoesNotCountAsDeployed(t *testing.T) {
	a, staging, _, _ := shipFixture(t)
	a.deployFn = nil
	var ev []string
	a.deployer = recorder{events: &ev, err: errors.New("upload failed")}
	if err := a.ship(".", "release-0.6.0", staging, "abc", "0.6.0", "s", false, func() error { ev = append(ev, "live"); return nil }, nil); err == nil {
		t.Fatal("a failed upload must fail the release")
	}
	if a.deployed || len(ev) != 1 {
		t.Errorf("no live check after a failed deploy: deployed=%v events=%v", a.deployed, ev)
	}
}

// The release workflow runs the public export after the release, and nothing may let it run after a failure.
func TestReleaseWorkflowExportsLastAndOnlyAfterTheReleasePassed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if os.IsNotExist(err) {
		t.Skip("release.yml exists only in the private build repository (.publish-exclude keeps it out of the public one)")
	}
	if err != nil {
		t.Fatal(err)
	}
	w := string(raw)
	rel, exp := strings.Index(w, `publish" release`), strings.Index(w, `publish" export`)
	if rel < 0 || exp < 0 || exp < rel {
		t.Fatalf("the export step must come after the release step (release at %d, export at %d)", rel, exp)
	}
	if strings.Contains(w, "continue-on-error") || strings.Contains(w, "if: always()") || strings.Contains(w, "if: failure()") {
		t.Error("no step may continue after a failure")
	}
}

// ---- the static kind ----

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for n, c := range files {
		p := filepath.Join(root, filepath.FromSlash(n))
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStaticKindVerifiesByChecksumOnly(t *testing.T) {
	good := map[string]string{"guide.pdf": "pdf bytes", "img/logo.png": "png bytes"}
	dir := t.TempDir()
	writeTree(t, dir, good)
	if err := writeSums(dir); err != nil {
		t.Fatal(err)
	}
	if err := verifyStatic(dir); err != nil {
		t.Fatalf("a folder with its own list must verify: %v", err)
	}
	tamper := map[string]func(string){
		"a changed file":   func(d string) { os.WriteFile(filepath.Join(d, "guide.pdf"), []byte("other"), 0o644) },
		"an unlisted file": func(d string) { os.WriteFile(filepath.Join(d, "extra.txt"), []byte("x"), 0o644) },
		"a missing file":   func(d string) { os.Remove(filepath.Join(d, "guide.pdf")) },
		"an empty file":    func(d string) { os.WriteFile(filepath.Join(d, "guide.pdf"), nil, 0o644) },
		"a path that climbs": func(d string) {
			os.WriteFile(filepath.Join(d, sumsFile), []byte(strings.Repeat("a", 64)+"  ../x\n"), 0o644)
		},
		"a bad line": func(d string) { os.WriteFile(filepath.Join(d, sumsFile), []byte("nonsense\n"), 0o644) },
	}
	for name, f := range tamper {
		d := t.TempDir()
		writeTree(t, d, good)
		writeSums(d)
		f(d)
		if err := verifyStatic(d); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

// ---- the edge Worker's logic, run by Node when it is installed ----

func TestEdgeWorkerLogicInNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; run `node deploy/edge/test.mjs` by hand")
	}
	cmd := exec.Command(node, filepath.Join("deploy", "edge", "test.mjs"))
	cmd.Dir = filepath.Join("..", "..")
	done := make(chan struct{})
	var out []byte
	go func() { out, err = cmd.CombinedOutput(); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the node test did not finish")
	}
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}
