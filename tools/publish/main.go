// Command publish is the one command the build server runs to ship a release.
//
//	publish release -version 0.6.0 -summary "what changed"   build, sign, verify, deploy, check live
//	publish data    -version 2027.1.1 -summary "..."         sign and deploy the knowledge data
//	publish static  -into docs -from <folder> -version V -summary "..."   deploy any folder of files, checked by SHA-256
//	publish status  [-notify]                                what is live, days until it expires
//	publish rollback [-to 0.5.0]                             put an earlier deployment back
//	publish adopt   -from <folder>                           seed the server with the files already live
//	publish export  -version 0.6.0                           push the clean source and tag to the public repo
//	publish notify-test                                      send a test message to the Discord channels
//
// Everything it needs comes from environment variables, never from flags, so
// no secret appears in a process list. See docs/PUBLISHING.md.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"encrypinv/internal/datasync"
)

// config is read from the environment once.
type config struct {
	Base       string // https://oss.encrypp.com (where users download from)
	Project    string // Cloudflare Pages project name
	State      string // folder that holds logs, the live copy, old releases, audit records
	Key        string // path to the primary signing key
	Backup     string // path to the second signing key (optional)
	Hook       string // Discord webhook for #releases (optional)
	AlertHook  string // Discord webhook for #alerts (optional, falls back to Hook)
	Heartbeat  string // URL pinged after a good status check (optional)
	PublicRepo string // where `export` pushes the clean source
	MainRef    string // the reviewed branch a release must come from (default origin/main)
	Rehearsal  bool   // throwaway keys and a preview project: address checks warn, not fail
	GateFile   string // PUBLISH_GATE_FILE: release gate rules (default: the built-in gate_rules.json)

	// Where the files go (see deploy.go). Default: Cloudflare Pages.
	Deployer      string   // PUBLISH_DEPLOYER: pages (default), worker or dir
	DeployDir     string   // PUBLISH_DEPLOY_DIR: target folder of the dir deployer
	DeployCommand string   // PUBLISH_DEPLOY_COMMAND: rehearsal stand-in for the upload
	WorkerName    string   // PUBLISH_WORKER_NAME (default PUBLISH_PROJECT)
	Zone          string   // PUBLISH_ZONE: the Cloudflare zone of the Worker routes
	Routes        []string // PUBLISH_WORKER_ROUTES, comma separated (default: derived from PUBLISH_BASE_URL)
	StripPrefix   string   // PUBLISH_WORKER_STRIP_PREFIX (default: the path of PUBLISH_BASE_URL)
	Keys          []ed25519.PublicKey
	Embedded      datasync.Config
}

func loadConfig(get func(string) string) (config, error) {
	c := config{
		Base: strings.TrimRight(get("PUBLISH_BASE_URL"), "/"), Project: get("PUBLISH_PROJECT"),
		State: get("PUBLISH_STATE"), Key: get("ENCRYP_SIGNING_KEY"), Backup: get("ENCRYP_SIGNING_BACKUP_KEY"),
		Hook: get("DISCORD_WEBHOOK_URL"), AlertHook: get("DISCORD_ALERTS_WEBHOOK_URL"),
		Heartbeat: get("PUBLISH_HEARTBEAT_URL"), PublicRepo: get("PUBLIC_REPO_URL"),
		Rehearsal: get("PUBLISH_REHEARSAL") == "1", MainRef: get("PUBLISH_MAIN_REF"), GateFile: get("PUBLISH_GATE_FILE"),
	}
	if c.Base == "" {
		return c, errors.New("PUBLISH_BASE_URL is not set (for example https://oss.encrypp.com)")
	}
	if c.State == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return c, errors.New("PUBLISH_STATE is not set and there is no home folder")
		}
		c.State = filepath.Join(home, ".encrypp-publish")
	}
	if c.AlertHook == "" {
		c.AlertHook = c.Hook
	}
	c.Deployer, c.DeployDir, c.DeployCommand = get("PUBLISH_DEPLOYER"), get("PUBLISH_DEPLOY_DIR"), get("PUBLISH_DEPLOY_COMMAND")
	c.WorkerName, c.Zone = get("PUBLISH_WORKER_NAME"), get("PUBLISH_ZONE")
	if c.WorkerName == "" {
		c.WorkerName = c.Project
	}
	route, prefix := routeFromBase(c.Base)
	for _, r := range strings.Split(get("PUBLISH_WORKER_ROUTES"), ",") {
		if r = strings.TrimSpace(r); r != "" {
			c.Routes = append(c.Routes, r)
		}
	}
	if len(c.Routes) == 0 && route != "" {
		c.Routes = []string{route}
	}
	if c.StripPrefix = get("PUBLISH_WORKER_STRIP_PREFIX"); c.StripPrefix == "" {
		c.StripPrefix = prefix
	}
	// Only the keys baked into the app count, so a release the app would reject is never published.
	// A rehearsal with throwaway keys adds them here and says so loudly.
	emb, err := datasync.LoadConfig(func(string) string { return "" })
	if err != nil {
		return c, err
	}
	c.Embedded = emb
	if c.Keys, err = emb.Keys(); err != nil {
		return c, err
	}
	if c.Rehearsal {
		for _, h := range strings.Split(get("PUBLISH_EXTRA_KEYS"), ",") {
			if h = strings.TrimSpace(h); h == "" {
				continue
			}
			k, err := datasync.ParsePublicKey(h)
			if err != nil {
				return c, fmt.Errorf("PUBLISH_EXTRA_KEYS: %w", err)
			}
			c.Keys = append(c.Keys, k)
		}
	}
	return c, nil
}

// app carries the config and the log every step writes to (screen and file).
type app struct {
	cfg config
	log io.Writer
	ctx context.Context

	// test hooks: a replacement for the Wrangler upload, and how often the live check retries
	steps                 []stepRec // the stages of this run, with times
	skipNote              string
	tail                  *tailBuf // the last log lines, for failure messages
	deployed, rolledBack  bool
	started               time.Time // when this run began (for the run record)
	runVersion, runCommit string
	runDry                bool
	deployFn              func(dir string) error
	deployer              deployer // where the files go; nil means Cloudflare Pages
	verifiedDir           string   // the one folder that passed verification; ship deploys nothing else
	tries                 int
	retry                 time.Duration
}

func (a *app) logf(format string, args ...any) {
	fmt.Fprintf(a.log, "%s  %s\n", time.Now().UTC().Format("2006-01-02T15:04:05Z"), fmt.Sprintf(format, args...))
}

// run starts a program in dir, streaming its output into the log. extra is added to the environment.
func (a *app) run(dir string, extra []string, name string, args ...string) error {
	a.logf("$ %s %s", name, strings.Join(args, " "))
	cmd := exec.CommandContext(a.ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), extra...)
	cmd.Stdout, cmd.Stderr = a.log, a.log
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// out runs a program and returns what it printed.
func (a *app) out(dir string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(a.ctx, name, args...)
	cmd.Dir = dir
	b, err := cmd.Output()
	return strings.TrimSpace(string(b)), err
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: publish release|data|static|status|rollback|adopt|export|notify-test [flags]")
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "publish:", err)
		os.Exit(2)
	}
	dep, err := newDeployer(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "publish:", err)
		os.Exit(2)
	}
	a := &app{cfg: cfg, log: os.Stdout, ctx: ctx, started: time.Now(), deployer: dep}
	var closeLog func()
	if cmd == "release" || cmd == "data" || cmd == "static" || cmd == "rollback" || cmd == "export" {
		closeLog = a.openLog(cmd)
		a.teeTail()
	}
	switch cmd {
	case "release":
		err = a.release(args)
	case "data":
		err = a.dataRelease(args)
	case "static":
		err = a.staticRelease(args)
	case "status":
		err = a.status(args)
	case "rollback":
		err = a.rollback(args)
	case "adopt":
		err = a.adopt(args)
	case "export":
		err = a.export(args)
	case "notify-test":
		err = a.notifyTest()
	default:
		err = fmt.Errorf("unknown command %q", cmd)
	}
	if cmd == "release" || cmd == "data" || cmd == "static" || cmd == "rollback" || cmd == "export" {
		a.recordRun(cmd, err)
	}
	if closeLog != nil {
		closeLog()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "publish:", err)
		os.Exit(1)
	}
}

// openLog also writes the log to <state>/logs/<time>-<command>.log and keeps the newest 90.
func (a *app) openLog(cmd string) func() {
	dir := filepath.Join(a.cfg.State, "logs")
	if os.MkdirAll(dir, 0o700) != nil {
		return nil
	}
	f, err := os.OpenFile(filepath.Join(dir, time.Now().UTC().Format("20060102-150405")+"-"+cmd+".log"), os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return nil
	}
	a.log = io.MultiWriter(os.Stdout, f)
	return func() {
		f.Close()
		pruneOldest(dir, 90)
	}
}
