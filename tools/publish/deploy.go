package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// A deployer puts a verified site folder where users download it. It is the one
// part of publish that knows which hosting service is in use, so changing the
// host means adding a deployer here and setting PUBLISH_DEPLOYER.
//
// The contract every deployer keeps:
//   - dir holds the whole site; all of it is published, none of it is changed.
//   - A deployer that is not atomic makes the commit files (release.json,
//     manifest.json, SHA256SUMS, see isCommitFile) visible last, so a client
//     never reads a manifest that names a file which is not there yet.
//   - publish only calls deploy for a folder that passed verification (ship
//     refuses anything else), and runs the live check afterwards.
type deployer interface {
	name() string
	check() error                    // is everything this deployer needs configured?
	deploy(a *app, dir string) error // publish dir
}

// newDeployer picks the deployer named by PUBLISH_DEPLOYER (default pages).
func newDeployer(c config) (deployer, error) {
	switch c.Deployer {
	case "":
		if c.DeployCommand != "" && c.Rehearsal { // the rehearsal stand-in keeps working unchanged
			return commandDeployer{cmd: c.DeployCommand}, nil
		}
		return pagesDeployer{project: c.Project}, nil
	case "pages":
		return pagesDeployer{project: c.Project}, nil
	case "worker":
		return workerDeployer{worker: c.WorkerName, zone: c.Zone, routes: c.Routes, prefix: c.StripPrefix}, nil
	case "dir":
		return dirDeployer{target: c.DeployDir}, nil
	}
	return nil, fmt.Errorf("PUBLISH_DEPLOYER %q is not known (pages, worker or dir)", c.Deployer)
}

// ---- pages: Cloudflare Pages by direct upload (today) ----

type pagesDeployer struct{ project string }

func (pagesDeployer) name() string { return "Cloudflare Pages" }

func (p pagesDeployer) check() error {
	if p.project == "" {
		return errors.New("PUBLISH_PROJECT is not set (the Cloudflare Pages project name)")
	}
	return nil
}

func pagesArgs(project, dir string) []string {
	return []string{"--yes", "wrangler@latest", "pages", "deploy", dir, "--project-name", project, "--branch", "main", "--commit-dirty=true"}
}

func (p pagesDeployer) deploy(a *app, dir string) error {
	return a.run(a.cfg.State, []string{"WRANGLER_HIDE_BANNER=true"}, "npx", pagesArgs(p.project, dir)...)
}

// ---- worker: a Cloudflare Worker with static assets (deploy/edge) ----

type workerDeployer struct {
	worker string // the Worker's name
	zone   string
	routes []string
	prefix string
}

func (workerDeployer) name() string { return "a Cloudflare Worker" }

func (w workerDeployer) check() error {
	switch {
	case w.worker == "":
		return errors.New("PUBLISH_WORKER_NAME (or PUBLISH_PROJECT) is not set: the Worker's name")
	case w.zone == "":
		return errors.New("PUBLISH_ZONE is not set: the Cloudflare zone the routes belong to, for example encrypp.com")
	case len(w.routes) == 0:
		return errors.New("no route: set PUBLISH_WORKER_ROUTES or a PUBLISH_BASE_URL that gives one")
	}
	return nil
}

// edgeParams fill the template deploy/edge/wrangler.toml.
type edgeParams struct {
	Name, Assets, Zone, Prefix string
	Routes                     []string
}

var placeholder = regexp.MustCompile(`__[A-Z_]+__`)

var tomlSafe = regexp.MustCompile(`^[A-Za-z0-9._/*:@-]*$`)

// renderEdge fills the placeholders. Every value must be plain characters, so a
// setting can never inject TOML.
func renderEdge(tmpl string, p edgeParams) (string, error) {
	for _, v := range append([]string{p.Name, p.Zone, p.Prefix}, p.Routes...) {
		if !tomlSafe.MatchString(v) {
			return "", fmt.Errorf("%q has characters that do not belong in a Worker setting", v)
		}
	}
	var routes []string
	for _, r := range p.Routes {
		routes = append(routes, fmt.Sprintf(`{ pattern = "%s", zone_name = "%s" }`, r, p.Zone))
	}
	if strings.ContainsAny(p.Assets, "\"\n") {
		return "", errors.New("the site folder name has characters that do not belong in a Worker setting")
	}
	out := strings.NewReplacer("__NAME__", p.Name, "__ASSETS__", p.Assets, "__STRIP_PREFIX__", p.Prefix,
		"__ROUTES__", strings.Join(routes, ", ")).Replace(tmpl)
	if placeholder.MatchString(out) {
		return "", errors.New("deploy/edge/wrangler.toml has a placeholder this tool does not know")
	}
	return out, nil
}

func (w workerDeployer) deploy(a *app, dir string) error {
	root, err := a.repoRoot()
	if err != nil {
		return err
	}
	work := filepath.Join(a.cfg.State, "edge")
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	for _, n := range []string{"worker.js", "logic.js"} {
		if err := copyFile(filepath.Join(root, "deploy", "edge", n), filepath.Join(work, n)); err != nil {
			return err
		}
	}
	tmpl, err := os.ReadFile(filepath.Join(root, "deploy", "edge", "wrangler.toml"))
	if err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	cfg, err := renderEdge(string(tmpl), edgeParams{Name: w.worker, Assets: filepath.ToSlash(abs), Zone: w.zone, Prefix: w.prefix, Routes: w.routes})
	if err != nil {
		return err
	}
	conf := filepath.Join(work, "wrangler.toml")
	if err := os.WriteFile(conf, []byte(cfg), 0o600); err != nil {
		return err
	}
	return a.run(a.cfg.State, []string{"WRANGLER_HIDE_BANNER=true"}, "npx", workerArgs(conf)...)
}

func workerArgs(conf string) []string {
	return []string{"--yes", "wrangler@latest", "deploy", "--config", conf}
}

// ---- dir: copy into a folder (rehearsals, tests, a plain web server's document root) ----

type dirDeployer struct{ target string }

func (dirDeployer) name() string { return "a local folder" }

func (d dirDeployer) check() error {
	if d.target == "" {
		return errors.New("PUBLISH_DEPLOY_DIR is not set: the folder to copy the site into")
	}
	return nil
}

func (d dirDeployer) deploy(a *app, dir string) error {
	order, err := publishFolder(dir, d.target)
	if err != nil {
		return err
	}
	a.logf("copied %d files into %s (commit files last)", len(order), d.target)
	return nil
}

// ---- command: a program given the folder as its last argument (rehearsal only) ----

type commandDeployer struct{ cmd string }

func (commandDeployer) name() string { return "the rehearsal command" }

func (c commandDeployer) check() error {
	if strings.TrimSpace(c.cmd) == "" {
		return errors.New("PUBLISH_DEPLOY_COMMAND is empty")
	}
	return nil
}

func (c commandDeployer) deploy(a *app, dir string) error {
	parts := strings.Fields(c.cmd)
	return a.run(a.cfg.State, nil, parts[0], append(parts[1:], dir)...)
}

// ---- helpers shared by deployers that are not atomic ----

// isCommitFile marks the files that make a release visible to clients.
func isCommitFile(rel string) bool {
	switch path.Base(rel) {
	case "release.json", "manifest.json", "SHA256SUMS", "SHA256SUMS.sig":
		return true
	}
	return false
}

// publishFolder copies src over dst: every file except the commit files first,
// then the commit files, then removes files in dst that src no longer has. It
// returns the order the files were written in.
func publishFolder(src, dst string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(files, func(i, j int) bool { return !isCommitFile(files[i]) && isCommitFile(files[j]) })
	for _, rel := range files {
		if err := copyFile(filepath.Join(src, filepath.FromSlash(rel)), filepath.Join(dst, filepath.FromSlash(rel))); err != nil {
			return files, err
		}
	}
	keep := map[string]bool{}
	for _, rel := range files {
		keep[rel] = true
	}
	_ = filepath.WalkDir(dst, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if rel, e := filepath.Rel(dst, p); e == nil && !keep[filepath.ToSlash(rel)] {
			_ = os.Remove(p)
		}
		return nil
	})
	return files, nil
}

// routeFromBase turns a public address into the Worker route that serves it:
// https://encrypp.com/oss gives "encrypp.com/oss/*" and the prefix "/oss".
func routeFromBase(base string) (route, prefix string) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return "", ""
	}
	prefix = strings.TrimRight(u.Path, "/")
	return u.Host + prefix + "/*", prefix
}
