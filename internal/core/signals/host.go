package signals

import (
	"net/netip"
	"net/url"
	"strings"

	"encrypinv/internal/core/knowledge"
)

// parsedURL is a string that is one whole URL with a usable host.
type parsedURL struct {
	scheme  string
	host    string // lower case, no brackets, no trailing dot
	display string // scheme://host[:port]/path without credentials or query
}

// parseURL reads s as one URL. A string with spaces, without a host, or with a
// template placeholder in the host (http://%s/, http://${HOST}/) is not one.
func parseURL(s string) (parsedURL, bool) {
	s = strings.Trim(strings.TrimSpace(s), "\"'`")
	if s == "" || len(s) > maxURLLength || !strings.Contains(s, "://") || strings.ContainsAny(s, " \t\r\n") {
		return parsedURL{}, false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return parsedURL{}, false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !validHost(host) {
		return parsedURL{}, false
	}
	disp := u.Scheme + "://" + u.Host + u.EscapedPath()
	return parsedURL{scheme: u.Scheme, host: host, display: disp}, true
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if i := strings.IndexByte(h, '%'); i >= 0 { // IPv6 zone
		h = h[:i]
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	if strings.HasPrefix(h, ".") || strings.HasPrefix(h, "-") {
		return false
	}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.', r == '_', r > 127:
		default:
			return false
		}
	}
	return true
}

// hostExcluded reports the id of the host class that contains host.
func hostExcluded(host string, sets []knowledge.HostClass) (string, bool) {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	ip, ipErr := netip.ParseAddr(host)
	for _, c := range sets {
		for _, n := range c.Names {
			if host == n || strings.HasSuffix(host, "."+n) {
				return c.ID, true
			}
		}
		if ipErr == nil {
			for _, cidr := range c.CIDRs {
				if nw, err := netip.ParsePrefix(cidr); err == nil && nw.Contains(ip.Unmap()) {
					return c.ID, true
				}
			}
		}
	}
	return "", false
}
