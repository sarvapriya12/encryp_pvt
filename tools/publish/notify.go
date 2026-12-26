package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// notify posts a short message to a Discord webhook. The tools folder may not
// import a network package (a rule test enforces it), so this runs curl, and
// the webhook address goes in on stdin, never on the command line where any
// user on the machine could read it. A failure is logged, never fatal: a
// release must not fail because Discord is down. The address is never logged.
func (a *app) notify(hook, msg string) {
	if hook == "" {
		return
	}
	if err := a.send(hook, msg); err != nil {
		a.logf("discord message not sent: %v", err)
		return
	}
	a.logf("discord message sent: %s", firstLine(msg))
}

// send posts one message and reports whether Discord accepted it. An empty hook is not an error.
func (a *app) send(hook, msg string) error {
	if hook == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]string{"content": truncate(msg, 1900)})
	cfg := "url = " + curlQuote(hook) + "\nheader = \"Content-Type: application/json\"\ndata = " + curlQuote(string(body)) + "\n"
	if err := runCurl(a.ctx, cfg); err != nil {
		return errors.New(strings.ReplaceAll(err.Error(), hook, "<webhook>")) // never let the address into a log
	}
	return nil
}

// notifyTest sends one message to each channel that is set up, so the connection can be proven
// without a release. It never prints a webhook address.
func (a *app) notifyTest() error {
	if a.cfg.Hook == "" && a.cfg.AlertHook == "" {
		return errors.New("no Discord webhook is set (DISCORD_WEBHOOK_URL, DISCORD_ALERTS_WEBHOOK_URL)")
	}
	host := "the build server"
	if h, err := os.Hostname(); err == nil {
		host = h
	}
	failed := false
	for _, ch := range []struct{ name, hook string }{{"releases", a.cfg.Hook}, {"alerts", a.cfg.AlertHook}} {
		switch {
		case ch.hook == "":
			fmt.Printf("%-9s not set\n", ch.name)
		default:
			if err := a.send(ch.hook, "Test message from "+host+" for the "+ch.name+" channel. If you can read this, the connection works."); err != nil {
				fmt.Printf("%-9s FAILED: %v\n", ch.name, err)
				failed = true
			} else {
				fmt.Printf("%-9s sent\n", ch.name)
			}
		}
	}
	if failed {
		return errors.New("a message was not delivered")
	}
	return nil
}

// ping calls the heartbeat address (a dead-man switch: silence means this server stopped).
func (a *app) ping() {
	if a.cfg.Heartbeat == "" {
		return
	}
	if err := runCurl(a.ctx, "url = "+curlQuote(a.cfg.Heartbeat)+"\n"); err != nil {
		a.logf("heartbeat not sent: %v", err)
	}
}

func runCurl(ctx context.Context, config string) error {
	// Discord sometimes answers 429 (slow down) or 5xx (a moment of trouble on its side). curl waits as
	// the server says and tries again, up to 4 more times; each try is limited to 15 seconds.
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "curl", "--silent", "--show-error", "--fail", "--retry", "4", "--retry-delay", "2", "--max-time", "15", "--config", "-")
	cmd.Stdin = strings.NewReader(config)
	if out, err := cmd.CombinedOutput(); err != nil {
		return &curlError{strings.TrimSpace(string(out))}
	}
	return nil
}

// curlError carries curl's own message, which does not contain the address.
type curlError struct{ msg string }

func (e *curlError) Error() string {
	if e.msg == "" {
		return "curl failed"
	}
	return e.msg
}

// curlQuote writes a value as a curl config string.
func curlQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

func truncate(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}
