// Package feedback implements the user-triggered review: build a payload,
// show it, ask for confirmation, send it to the feedback Worker. It is one of
// the only two packages allowed to use the network (the other is datasync);
// tests/rules enforces that. Nothing here runs unless the feedback command is
// invoked by the user, and nothing is sent without confirmation or --yes.
package feedback

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Environment overrides. They let a maintainer or a test point the command at
// another endpoint without a rebuild.
const (
	EnvEndpoint       = "ENCRYP_FEEDBACK_URL"
	EnvDiscussionsURL = "ENCRYP_FEEDBACK_DISCUSSIONS_URL"
)

//go:embed config.json
var embeddedConfig []byte

// Config holds the two values that are placeholders until the maintainer
// supplies real ones. They live in config.json, not in logic.
type Config struct {
	// Endpoint is the base URL of the Worker, without a trailing path.
	Endpoint string `json:"endpoint"`
	// DiscussionsURL is the public page (issues or discussions) shown after
	// sending, and on failure. It is printed only when LinkIsReal.
	DiscussionsURL string `json:"discussions_url"`
}

// LinkIsReal reports whether the fallback link can be shown to a person: an
// https address that is not a template path (owner and repo as words), not a reserved ".invalid"
// host and not an example domain. Anything else is a placeholder.
func (c Config) LinkIsReal() bool {
	u, err := url.Parse(strings.TrimSpace(c.DiscussionsURL))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return false
	}
	// A template path: the first two segments are literally "owner" and "repo".
	if seg := strings.Split(strings.Trim(u.Path, "/"), "/"); len(seg) >= 2 && strings.EqualFold(seg[0], "owner") && strings.EqualFold(seg[1], "repo") {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h != "invalid" && !strings.HasSuffix(h, ".invalid") &&
		h != "example" && !strings.HasPrefix(h, "example.") && !strings.Contains(h, ".example.") &&
		!strings.HasSuffix(h, ".example")
}

// ErrNotConfigured means the endpoint is empty or uses the reserved ".invalid"
// top-level domain (RFC 2606), which can never resolve. No request is made.
var ErrNotConfigured = errors.New("the feedback endpoint is not configured in this build")

// LoadConfig reads the embedded config and applies environment overrides.
func LoadConfig(getenv func(string) string) (Config, error) {
	var c Config
	if err := json.Unmarshal(embeddedConfig, &c); err != nil {
		return Config{}, fmt.Errorf("embedded feedback config: %w", err)
	}
	if getenv != nil {
		if v := strings.TrimSpace(getenv(EnvEndpoint)); v != "" {
			c.Endpoint = v
		}
		if v := strings.TrimSpace(getenv(EnvDiscussionsURL)); v != "" {
			c.DiscussionsURL = v
		}
	}
	c.Endpoint = strings.TrimRight(c.Endpoint, "/")
	return c, nil
}

// Check validates the endpoint: https only (plain http only for a loopback
// host, which keeps tests and local Worker development possible), no
// credentials, query or fragment.
func (c Config) Check() error {
	if c.Endpoint == "" {
		return ErrNotConfigured
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("feedback endpoint %q is not a valid URL", c.Endpoint)
	}
	host := strings.ToLower(u.Hostname())
	if host == "invalid" || strings.HasSuffix(host, ".invalid") {
		return ErrNotConfigured
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("feedback endpoint %q must not contain credentials, a query or a fragment", c.Endpoint)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopback(host) {
			return fmt.Errorf("feedback endpoint %q must use https", c.Endpoint)
		}
	default:
		return fmt.Errorf("feedback endpoint %q must use https", c.Endpoint)
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
