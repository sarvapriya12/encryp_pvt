package feedback_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"encrypinv/internal/feedback"
)

const (
	testReceipt = "0123456789abcdef0123456789abcdef"
	testLink    = "https://github.com/encrypp/encrypScanner/issues"
	testBits    = 10 // easy proof of work keeps the tests fast
)

type seen struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

type fakeServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []seen
}

func (f *fakeServer) requests() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen(nil), f.reqs...)
}

// newServer starts a server that behaves like the Worker for the cases the
// client cares about and records every request. extra, if non-nil, may answer
// a request itself (return true when it did).
func newServer(t *testing.T, minBits int, extra func(w http.ResponseWriter, r *http.Request, body []byte) bool) *fakeServer {
	t.Helper()
	f := &fakeServer{}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs = append(f.reqs, seen{r.Method, r.URL.Path, r.Header.Clone(), body})
		f.mu.Unlock()
		if extra != nil && extra(w, r, body) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/feedback":
			if r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(415)
				return
			}
			if err := feedback.VerifyPoW(r.Header.Get(feedback.PoWHeader), body, time.Now().Unix(), minBits, 600); err != nil {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"pow"}`)
				return
			}
			w.WriteHeader(201)
			_, _ = io.WriteString(w, `{"receipt":"`+testReceipt+`"}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/feedback/"+testReceipt:
			_, _ = io.WriteString(w, `{"deleted":true}`)
		default:
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":"not_found"}`)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

func clientFor(f *fakeServer) *feedback.Client {
	c := feedback.NewClient(feedback.Config{Endpoint: f.URL, DiscussionsURL: testLink})
	c.PoWBits = testBits
	return c
}

type run struct {
	out, err bytes.Buffer
}

func (r *run) opts(in string, c *feedback.Client) feedback.Options {
	return feedback.Options{In: strings.NewReader(in), Out: &r.out, Err: &r.err, Client: c}
}

// previewBody extracts the exact body line from the preview text.
func previewBody(t *testing.T, stderr string) []byte {
	t.Helper()
	for _, line := range strings.Split(stderr, "\n") {
		if strings.HasPrefix(line, feedback.BodyMarker) {
			return []byte(strings.TrimPrefix(line, feedback.BodyMarker))
		}
	}
	t.Fatalf("no body line in preview:\n%s", stderr)
	return nil
}

func asUsage(err error) (*feedback.UsageError, bool) {
	var u *feedback.UsageError
	ok := errors.As(err, &u)
	return u, ok
}

func TestPayloadValidation(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, rating, comment string
		ok                    bool
	}{
		{"good", "good", "", true},
		{"okay upper", "OKAY", "", true},
		{"bad with comment", " bad ", "slow on big repos", true},
		{"unknown rating", "great", "", false},
		{"empty rating", "", "", false},
		{"1000 ascii", "good", strings.Repeat("a", 1000), true},
		{"1001 ascii", "good", strings.Repeat("a", 1001), false},
		{"1000 multibyte runes (4000 bytes)", "good", strings.Repeat("\U0001F600", 1000), true},
		{"1001 multibyte runes", "good", strings.Repeat("\U0001F600", 1001), false},
		{"nul byte", "good", "a\x00b", false},
		{"escape char", "good", "a\x1bb", false},
		{"newline and tab ok", "good", "a\n\tb", true},
		{"invalid utf8", "good", "a\xffb", false},
		{"whitespace only counts as empty", "good", "   \n ", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, err := feedback.NewPayload(c.rating, c.comment)
			if (err == nil) != c.ok {
				t.Fatalf("err = %v, want ok=%v", err, c.ok)
			}
		})
	}
}

func TestOverlongCommentMessageIsClear(t *testing.T) {
	t.Parallel()
	_, err := feedback.NormalizeComment(strings.Repeat("x", 1001))
	if err == nil || !strings.Contains(err.Error(), "1001") || !strings.Contains(err.Error(), "1000") {
		t.Fatalf("message should state the length and the limit, got %v", err)
	}
}

func TestMarshalIsExactAndMinimal(t *testing.T) {
	t.Parallel()
	b, err := feedback.Payload{Rating: feedback.Good, Comment: "a<b & \"c\"\nd"}.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"rating":"good","comment":"a<b & \"c\"\nd"}`
	if string(b) != want {
		t.Fatalf("body = %s\nwant   %s", b, want)
	}
	b, _ = feedback.Payload{Rating: feedback.Bad}.Marshal()
	if string(b) != `{"rating":"bad"}` {
		t.Fatalf("no-comment body = %s", b)
	}
	// Only these two keys can ever appear.
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil || len(m) != 1 {
		t.Fatalf("unexpected keys: %v %v", m, err)
	}
}

func TestMaxBodyFits(t *testing.T) {
	t.Parallel()
	// 1000 characters that JSON escapes to six bytes each (U+2028) still fit.
	c := strings.Repeat(" ", 1000)
	p, err := feedback.NewPayload("good", c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.Marshal()
	if err != nil {
		t.Fatalf("worst-case comment must fit: %v", err)
	}
	if len(b) > feedback.MaxBodyBytes {
		t.Fatalf("%d > %d", len(b), feedback.MaxBodyBytes)
	}
}

func TestPoWVectorAndVerify(t *testing.T) {
	t.Parallel()
	// This vector is repeated in deploy/feedback-worker/test/logic.test.ts.
	body := []byte(`{"rating":"good","comment":"vector"}`)
	const ts = int64(1800000000)
	got, err := feedback.SolvePoW(context.Background(), body, ts, 12)
	if err != nil {
		t.Fatal(err)
	}
	if got != powVector {
		t.Fatalf("solver output %q, vector %q (update both test suites together)", got, powVector)
	}
	if err := feedback.VerifyPoW(got, body, ts, 12, 600); err != nil {
		t.Fatal(err)
	}
	// Changing the body, the minimum, the clock or the nonce must fail.
	if feedback.VerifyPoW(got, append([]byte("x"), body...), ts, 12, 600) == nil {
		t.Error("a different body must not verify")
	}
	if feedback.VerifyPoW(got, body, ts, 13, 600) == nil {
		t.Error("a token below the server minimum must not verify")
	}
	if feedback.VerifyPoW(got, body, ts+601, 12, 600) == nil {
		t.Error("a stale token must not verify")
	}
	if feedback.VerifyPoW(got, body, ts-601, 12, 600) == nil {
		t.Error("a future token must not verify")
	}
	if feedback.VerifyPoW("1:12:1800000000:497", body, ts, 12, 600) == nil {
		t.Error("a wrong nonce must not verify")
	}
}

func TestPoWCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := feedback.SolvePoW(ctx, []byte("x"), 1, 26); err == nil {
		t.Fatal("expected a context error")
	}
}

func TestNonInteractiveRequiresFlagsAndYes(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	for _, c := range []struct {
		name string
		o    func(*feedback.Options)
	}{
		{"no flags", func(o *feedback.Options) {}},
		{"rating without yes", func(o *feedback.Options) { o.Rating = "good" }},
		{"yes without rating", func(o *feedback.Options) { o.Yes = true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			var r run
			o := r.opts("y\n", clientFor(srv)) // even a "y" on stdin must not be used
			c.o(&o)
			err := feedback.Run(context.Background(), o)
			if _, ok := asUsage(err); !ok {
				t.Fatalf("err = %v, want UsageError", err)
			}
		})
	}
	if n := len(srv.requests()); n != 0 {
		t.Fatalf("%d requests reached the server, want 0", n)
	}
}

func TestInteractiveDeclineSendsNothing(t *testing.T) {
	t.Parallel()
	for _, answer := range []string{"n\n", "\n", "no\n", "maybe\n", ""} {
		srv := newServer(t, testBits, nil)
		var r run
		o := r.opts("1\nnice\n"+answer, clientFor(srv))
		o.Interactive = true
		if err := feedback.Run(context.Background(), o); err != nil {
			t.Fatalf("answer %q: %v", answer, err)
		}
		if n := len(srv.requests()); n != 0 {
			t.Fatalf("answer %q: %d requests, want 0", answer, n)
		}
		if !strings.Contains(r.err.String(), "Nothing was sent.") || r.out.Len() != 0 {
			t.Fatalf("answer %q: stderr=%q stdout=%q", answer, r.err.String(), r.out.String())
		}
	}
}

func TestInteractiveSendPreviewEqualsBytesSent(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	var r run
	o := r.opts("2\nworks, but <slow> & \"odd\"\ny\n", clientFor(srv))
	o.Interactive = true
	if err := feedback.Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	reqs := srv.requests()
	if len(reqs) != 1 {
		t.Fatalf("%d requests, want 1", len(reqs))
	}
	if got := previewBody(t, r.err.String()); !bytes.Equal(got, reqs[0].Body) {
		t.Fatalf("preview body %q != sent body %q", got, reqs[0].Body)
	}
	if string(reqs[0].Body) != `{"rating":"okay","comment":"works, but <slow> & \"odd\""}` {
		t.Fatalf("body = %s", reqs[0].Body)
	}
	if !strings.Contains(r.err.String(), "do not include secrets") {
		t.Error("the secrets warning must be shown")
	}
	out := r.out.String()
	for _, want := range []string{"Thank you for the review.", testLink, testReceipt} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout lacks %q: %s", want, out)
		}
	}
}

func TestRequestCarriesNothingExtra(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	var r run
	o := r.opts("", clientFor(srv))
	o.Rating, o.Yes = "good", true
	if err := feedback.Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	req := srv.requests()[0]
	if string(req.Body) != `{"rating":"good"}` {
		t.Fatalf("body = %s", req.Body)
	}
	if req.Method != "POST" || req.Path != "/v1/feedback" {
		t.Fatalf("%s %s", req.Method, req.Path)
	}
	if ua := req.Header.Get("User-Agent"); ua != "encrypp-inv" {
		t.Errorf("User-Agent = %q, want the generic \"encrypp-inv\" with no version", ua)
	}
	// Whatever is set must be on this short allow-list.
	allowed := map[string]bool{"User-Agent": true, "Accept": true, "Content-Type": true, "Content-Length": true,
		"Accept-Encoding": true, http.CanonicalHeaderKey(feedback.PoWHeader): true}
	for h := range req.Header {
		if !allowed[http.CanonicalHeaderKey(h)] {
			t.Errorf("unexpected request header %q", h)
		}
	}
	if err := feedback.VerifyPoW(req.Header.Get(feedback.PoWHeader), req.Body, time.Now().Unix(), testBits, 600); err != nil {
		t.Error(err)
	}
}

func TestOverlongCommentFlagRejectedLocally(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	var r run
	o := r.opts("", clientFor(srv))
	o.Rating, o.Yes, o.CommentSet, o.Comment = "good", true, true, strings.Repeat("x", 1001)
	err := feedback.Run(context.Background(), o)
	if u, ok := asUsage(err); !ok || !strings.Contains(u.Msg, "1000") {
		t.Fatalf("err = %v", err)
	}
	if len(srv.requests()) != 0 {
		t.Fatal("an over-long comment must never reach the network")
	}
}

func TestInteractiveOverlongCommentReasks(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	var r run
	o := r.opts("good\n"+strings.Repeat("x", 1001)+"\nfine\ny\n", clientFor(srv))
	o.Interactive = true
	if err := feedback.Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.err.String(), "limit is 1000") {
		t.Errorf("expected a length message:\n%s", r.err.String())
	}
	if got := string(srv.requests()[0].Body); got != `{"rating":"good","comment":"fine"}` {
		t.Fatalf("body = %s", got)
	}
}

func TestServerFailurePrintsLink(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, func(w http.ResponseWriter, r *http.Request, b []byte) bool {
		w.WriteHeader(500)
		return true
	})
	var r run
	o := r.opts("", clientFor(srv))
	o.Rating, o.Yes = "bad", true
	err := feedback.Run(context.Background(), o)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(r.err.String(), testLink) {
		t.Fatalf("fallback link missing:\n%s", r.err.String())
	}
	if r.out.Len() != 0 {
		t.Fatalf("no thank-you on failure, got %q", r.out.String())
	}
}

func TestTimeout(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	srv := newServer(t, testBits, func(w http.ResponseWriter, r *http.Request, b []byte) bool {
		<-release
		return true
	})
	t.Cleanup(func() { close(release) })
	c := clientFor(srv)
	c.HTTP.Timeout = 150 * time.Millisecond
	var r run
	o := r.opts("", c)
	o.Rating, o.Yes = "good", true
	start := time.Now()
	err := feedback.Run(context.Background(), o)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err=%v after %v", err, time.Since(start))
	}
	if !strings.Contains(r.err.String(), testLink) {
		t.Fatal("fallback link missing")
	}
}

type failTransport struct{ t *testing.T }

func (f failTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.t.Error("a network request was attempted")
	return nil, io.ErrUnexpectedEOF
}

func TestPlaceholderEndpointMakesNoRequest(t *testing.T) {
	t.Parallel()
	for _, ep := range []string{"https://feedback.example.invalid", "https://x.invalid", "", "http://example.com", "ftp://h", "https://u:p@h.example", "https://h.example/?q=1"} {
		c := feedback.NewClient(feedback.Config{Endpoint: ep, DiscussionsURL: testLink})
		c.HTTP = &http.Client{Transport: failTransport{t}}
		var r run
		o := r.opts("", c)
		o.Rating, o.Yes = "good", true
		err := feedback.Run(context.Background(), o)
		if err == nil {
			t.Fatalf("%q: expected an error", ep)
		}
		if !strings.Contains(r.err.String(), testLink) {
			t.Errorf("%q: fallback link missing", ep)
		}
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	t.Parallel()
	other := newServer(t, testBits, nil)
	srv := newServer(t, testBits, func(w http.ResponseWriter, r *http.Request, b []byte) bool {
		http.Redirect(w, r, other.URL+"/v1/feedback", http.StatusTemporaryRedirect)
		return true
	})
	var r run
	o := r.opts("", clientFor(srv))
	o.Rating, o.Yes = "good", true
	if err := feedback.Run(context.Background(), o); err == nil {
		t.Fatal("a redirect must count as failure")
	}
	if len(other.requests()) != 0 {
		t.Fatal("the review was forwarded to the redirect target")
	}
}

func TestHarderProofIsRetriedOnce(t *testing.T) {
	t.Parallel()
	calls := 0
	srv := newServer(t, 12, func(w http.ResponseWriter, r *http.Request, b []byte) bool {
		calls++
		if calls == 1 {
			w.WriteHeader(400)
			_, _ = io.WriteString(w, `{"error":"pow_too_easy","min_bits":12}`)
			return true
		}
		return false
	})
	c := clientFor(srv) // starts at 10 bits
	id, err := c.Send(context.Background(), []byte(`{"rating":"good"}`))
	if err != nil || id != testReceipt {
		t.Fatalf("id=%q err=%v", id, err)
	}
	reqs := srv.requests()
	if len(reqs) != 2 || !bytes.Equal(reqs[0].Body, reqs[1].Body) {
		t.Fatalf("want two identical bodies, got %d", len(reqs))
	}
	// A demand above the client's ceiling is refused, not obeyed.
	srv2 := newServer(t, testBits, func(w http.ResponseWriter, r *http.Request, b []byte) bool {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":"pow_too_easy","min_bits":40}`)
		return true
	})
	if _, err := clientFor(srv2).Send(context.Background(), []byte(`{"rating":"good"}`)); err == nil {
		t.Fatal("expected failure")
	}
	if n := len(srv2.requests()); n != 1 {
		t.Fatalf("%d requests, want 1 (no retry above the ceiling)", n)
	}
}

func TestBadReceiptAndHugeReply(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, func(w http.ResponseWriter, r *http.Request, b []byte) bool {
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"receipt":"not-a-receipt"}`)
		return true
	})
	if _, err := clientFor(srv).Send(context.Background(), []byte(`{"rating":"good"}`)); err == nil {
		t.Fatal("a malformed receipt must be an error")
	}
	big := newServer(t, testBits, func(w http.ResponseWriter, r *http.Request, b []byte) bool {
		w.WriteHeader(201)
		_, _ = w.Write(bytes.Repeat([]byte("a"), 200*1024))
		return true
	})
	if _, err := clientFor(big).Send(context.Background(), []byte(`{"rating":"good"}`)); err == nil {
		t.Fatal("an oversized reply must be an error")
	}
}

func TestBodyOverLimitNotSent(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	if _, err := clientFor(srv).Send(context.Background(), bytes.Repeat([]byte("a"), feedback.MaxBodyBytes+1)); err == nil {
		t.Fatal("expected an error")
	}
	if len(srv.requests()) != 0 {
		t.Fatal("an oversized body must not be sent")
	}
}

func TestCancelledContextIsReported(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var r run
	o := r.opts("", clientFor(srv))
	o.Rating, o.Yes = "good", true
	if err := feedback.Run(ctx, o); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestDelete(t *testing.T) {
	t.Parallel()
	srv := newServer(t, testBits, nil)
	var r run
	// Needs --yes without a terminal.
	o := r.opts("", clientFor(srv))
	o.Delete = testReceipt
	if _, ok := asUsage(feedback.Run(context.Background(), o)); !ok {
		t.Fatal("expected a usage error without --yes")
	}
	// Bad receipt format.
	o = r.opts("", clientFor(srv))
	o.Delete, o.Yes = "nope", true
	if _, ok := asUsage(feedback.Run(context.Background(), o)); !ok {
		t.Fatal("expected a usage error for a bad receipt")
	}
	// Combined with a rating.
	o = r.opts("", clientFor(srv))
	o.Delete, o.Yes, o.Rating = testReceipt, true, "good"
	if _, ok := asUsage(feedback.Run(context.Background(), o)); !ok {
		t.Fatal("expected a usage error when combined with --rating")
	}
	if len(srv.requests()) != 0 {
		t.Fatal("nothing should have been sent yet")
	}
	// Interactive decline, then success.
	o = r.opts("n\n", clientFor(srv))
	o.Delete, o.Interactive = testReceipt, true
	if err := feedback.Run(context.Background(), o); err != nil || len(srv.requests()) != 0 {
		t.Fatalf("decline: err=%v requests=%d", err, len(srv.requests()))
	}
	o = r.opts("y\n", clientFor(srv))
	o.Delete, o.Interactive = testReceipt, true
	if err := feedback.Run(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].Method != "DELETE" || reqs[0].Path != "/v1/feedback/"+testReceipt || len(reqs[0].Body) != 0 {
		t.Fatalf("requests = %+v", reqs)
	}
	// Unknown receipt maps to ErrNotFound.
	o = r.opts("", clientFor(srv))
	o.Delete, o.Yes = strings.Repeat("f", 32), true
	if err := feedback.Run(context.Background(), o); !errors.Is(err, feedback.ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestLoadConfigDefaultsAndOverrides(t *testing.T) {
	t.Parallel()
	c, err := feedback.LoadConfig(func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	if c.Endpoint != "https://feedback.example.invalid" || c.DiscussionsURL != testLink {
		t.Fatalf("defaults are the placeholder endpoint and the issues page, got %+v", c)
	}
	if !c.LinkIsReal() {
		t.Fatalf("the embedded fallback link must be a real address, got %q", c.DiscussionsURL)
	}
	if !errors.Is(c.Check(), feedback.ErrNotConfigured) {
		t.Fatalf("placeholder must report not configured, got %v", c.Check())
	}
	c, _ = feedback.LoadConfig(func(k string) string {
		return map[string]string{feedback.EnvEndpoint: " http://127.0.0.1:9/ ", feedback.EnvDiscussionsURL: "https://x.example/d"}[k]
	})
	if c.Endpoint != "http://127.0.0.1:9" || c.DiscussionsURL != "https://x.example/d" || c.Check() != nil {
		t.Fatalf("override: %+v %v", c, c.Check())
	}
}

func TestLinkIsReal(t *testing.T) {
	t.Parallel()
	for link, want := range map[string]bool{
		"https://github.com/encrypp/encrypScanner/issues": true,
		"https://github.com/OWNER/REPO/discussions":       false,
		"https://github.com/owner/repo/issues":            false,
		"https://feedback.example.invalid/x":              false,
		"https://example.com/feedback":                    false,
		"https://help.example.org":                        false,
		"http://github.com/encrypp/encrypScanner":         false,
		"":          false,
		"not a url": false,
	} {
		if got := (feedback.Config{DiscussionsURL: link}).LinkIsReal(); got != want {
			t.Errorf("LinkIsReal(%q) = %v, want %v", link, got, want)
		}
	}
}

func TestNoPlaceholderLinkIsEverPrinted(t *testing.T) {
	t.Parallel()
	c := feedback.NewClient(feedback.Config{Endpoint: "https://feedback.example.invalid", DiscussionsURL: "https://github.com/OWNER/REPO/discussions"})
	c.HTTP = &http.Client{Transport: failTransport{t}}
	var r run
	o := r.opts("", c)
	o.Rating, o.Yes = "good", true
	if err := feedback.Run(context.Background(), o); err == nil {
		t.Fatal("expected an error")
	}
	got := r.err.String()
	if strings.Contains(got, "OWNER/REPO") || strings.Contains(got, "http") {
		t.Errorf("a placeholder link was printed:\n%s", got)
	}
	if !strings.Contains(got, "not set up") {
		t.Errorf("the message should say feedback is not set up:\n%s", got)
	}
}
