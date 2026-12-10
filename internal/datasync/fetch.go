package datasync

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The only network code in this package. Rules:
//   - https only; plain http solely for a loopback base URL (local mirror, tests)
//   - redirects are followed only to https URLs, at most maxRedirects hops
//   - the request carries a generic client name and nothing else: no tool
//     version, no platform, no identifier, no cookies, no Referer
//   - every reply is size-limited while it is read
//   - the reply is untrusted until the signature and hash checks pass
const (
	UserAgent     = "encryp-inv" // generic on purpose
	maxRedirects  = 5
	ManifestFile  = "manifest.json"
	DefaultBudget = 60 * time.Second
)

// ErrFetch wraps transport and HTTP-level failures.
var ErrFetch = errors.New("download failed")

// Fetcher downloads the manifest and the bundle from a base URL.
type Fetcher struct {
	BaseURL          string
	HTTP             *http.Client // nil means a client with the production settings
	MaxManifestBytes int64        // 0 means MaxManifestBytes
	// Timeout bounds one request including reading the reply (0 means DefaultBudget).
	// Callers may also pass a context with a shorter deadline.
	Timeout time.Duration
}

// NewFetcher validates the base URL and returns a fetcher with production settings.
func NewFetcher(baseURL string) (*Fetcher, error) {
	if _, err := CheckBaseURL(baseURL); err != nil {
		return nil, err
	}
	return &Fetcher{BaseURL: strings.TrimRight(baseURL, "/")}, nil
}

func (f *Fetcher) client() *http.Client {
	var c http.Client
	if f.HTTP != nil {
		c = *f.HTTP // a copy: the caller's client is never modified
	}
	if c.Transport == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.ResponseHeaderTimeout = 15 * time.Second
		c.Transport = tr
	}
	c.Jar = nil // no cookies, ever
	c.CheckRedirect = checkRedirect
	t := f.Timeout
	if t == 0 {
		t = DefaultBudget
	}
	if c.Timeout == 0 || c.Timeout > t {
		c.Timeout = t
	}
	return &c
}

// checkRedirect allows https hops only and strips the Referer header, so a
// redirect can never downgrade to http or tell the next host where we came from.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return fmt.Errorf("%w: more than %d redirects", ErrFetch, maxRedirects)
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("%w: refusing a redirect to %s (https only)", ErrFetch, req.URL.Scheme)
	}
	req.Header.Del("Referer")
	return nil
}

// Manifest downloads the manifest envelope (a few kilobytes at most).
func (f *Fetcher) Manifest(ctx context.Context) ([]byte, error) {
	limit := f.MaxManifestBytes
	if limit <= 0 {
		limit = MaxManifestBytes
	}
	return f.get(ctx, ManifestFile, limit, false)
}

// Bundle downloads the bundle named by a verified manifest. The reply must be
// exactly size bytes; anything longer is cut off and rejected.
func (f *Fetcher) Bundle(ctx context.Context, name string, size int64) ([]byte, error) {
	if !bundleNameRE.MatchString(name) {
		return nil, fmt.Errorf("%w: bad bundle name", ErrFetch)
	}
	if size < 1 || size > MaxBundleBytes {
		return nil, fmt.Errorf("%w: bad bundle size", ErrFetch)
	}
	return f.get(ctx, name, size, true)
}

func (f *Fetcher) get(ctx context.Context, name string, limit int64, exact bool) ([]byte, error) {
	if _, err := CheckBaseURL(f.BaseURL); err != nil {
		return nil, err
	}
	target := strings.TrimRight(f.BaseURL, "/") + "/" + url.PathEscape(name)
	cl := f.client()
	ctx, cancel := context.WithTimeout(ctx, cl.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFetch, err)
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFetch, unwrapURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: the server answered HTTP %d for %s", ErrFetch, resp.StatusCode, name)
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%w: %s is %d bytes, the limit is %d", ErrFetch, name, resp.ContentLength, limit)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil {
		// A server may close a response cleanly just as the deadline passes;
		// what arrived is then cut off, not complete.
		err = ctx.Err()
	}
	if err != nil {
		return nil, fmt.Errorf("%w: reading %s: %v", ErrFetch, name, unwrapURLError(err))
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w: %s is larger than the limit of %d bytes", ErrFetch, name, limit)
	}
	if exact && int64(len(body)) != limit {
		return nil, fmt.Errorf("%w: %s is %d bytes, the signed manifest says %d", ErrFetch, name, len(body), limit)
	}
	return body, nil
}

// unwrapURLError drops the URL from *url.Error so messages stay short.
func unwrapURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
