package datasync

import (
	"crypto/ed25519"
	_ "embed"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

//go:embed config.json
var embeddedConfig []byte

// Environment variable that overrides the base URL (for mirrors). Signatures
// make any mirror safe, so this is a convenience, not a trust decision.
const EnvDataURL = "ENCRYP_DATA_URL"

// EnvExtraKeys adds trusted public keys (hex, comma separated) to the embedded
// ones. It exists for organisations that run their own mirror with their own
// signing key, and for tests that sign with throwaway keys. It only adds keys:
// the embedded keys stay trusted, and `data status` reports when extra keys are active.
const EnvExtraKeys = "ENCRYP_DATA_EXTRA_KEYS"

// Config is the build-time configuration, embedded from config.json so the
// hosting URL and the public keys are data, not logic. The values shipped in
// the repository are placeholders: base_url is a reserved .invalid host and
// both keys are empty until the key ceremony in docs/DISTRIBUTION.md has run.
type Config struct {
	BaseURL         string `json:"base_url"`
	AppURL          string `json:"app_url"`          // where release.json and the app archives are served
	BaselineVersion string `json:"baseline_version"` // version of the data embedded in the binary
	PrimaryKey      string `json:"primary_key"`      // hex Ed25519 public key
	BackupKey       string `json:"backup_key"`       // hex Ed25519 public key, kept offline for rotation

	// ExtraKeys comes from EnvExtraKeys, never from config.json.
	ExtraKeys []string `json:"-"`
}

// LoadConfig reads the embedded configuration and applies the URL override.
func LoadConfig(getenv func(string) string) (Config, error) {
	var c Config
	if err := strictJSON(embeddedConfig, &c); err != nil {
		return Config{}, fmt.Errorf("embedded datasync config: %w", err)
	}
	if getenv != nil {
		if v := strings.TrimSpace(getenv(EnvDataURL)); v != "" {
			c.BaseURL = v
		}
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	c.AppURL = strings.TrimRight(c.AppURL, "/")
	if getenv != nil {
		for _, h := range strings.Split(getenv(EnvExtraKeys), ",") {
			if h = strings.TrimSpace(h); h != "" {
				c.ExtraKeys = append(c.ExtraKeys, h)
			}
		}
	}
	if _, err := ParseVersion(c.BaselineVersion); err != nil {
		return Config{}, fmt.Errorf("embedded datasync config: baseline_version: %w", err)
	}
	return c, nil
}

// Keys returns the embedded public keys (none while the keys are placeholders).
func (c Config) Keys() ([]ed25519.PublicKey, error) {
	var out []ed25519.PublicKey
	add := func(name, h string) error {
		if h == "" {
			return nil
		}
		k, err := ParsePublicKey(h)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		out = append(out, k)
		return nil
	}
	if err := add("primary_key", c.PrimaryKey); err != nil {
		return nil, err
	}
	if err := add("backup_key", c.BackupKey); err != nil {
		return nil, err
	}
	for _, h := range c.ExtraKeys {
		if err := add(EnvExtraKeys, h); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CheckBaseURL accepts https URLs, and plain http only for a loopback host
// (local mirrors and tests). It rejects credentials, queries and fragments.
func CheckBaseURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("the data URL is not a valid absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the data URL may not carry credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, errors.New("the data URL must use https (plain http is only accepted for a loopback host)")
		}
	default:
		return nil, errors.New("the data URL must use https")
	}
	return u, nil
}

func isLoopbackHost(h string) bool {
	if h == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(h)
	return err == nil && a.IsLoopback()
}
