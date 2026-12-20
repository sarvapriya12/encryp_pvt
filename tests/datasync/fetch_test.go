package datasync_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/datasync"
)

func TestFetchHappyPathSendsOnlyAGenericClientName(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	srv.set("manifest.json", []byte(`{"hello":"world"}`))
	got, err := srv.fetcher().Manifest(context.Background())
	if err != nil || string(got) != `{"hello":"world"}` {
		t.Fatalf("got %q, %v", got, err)
	}
	srv.mu.Lock()
	hdr, url := srv.lastHdr.Clone(), srv.lastURL
	srv.mu.Unlock()
	if hdr.Get("User-Agent") != "encrypp-inv" {
		t.Errorf("User-Agent = %q, want the generic name with no version", hdr.Get("User-Agent"))
	}
	allowed := map[string]bool{"User-Agent": true, "Accept": true, "Accept-Encoding": true}
	for k := range hdr {
		if !allowed[k] {
			t.Errorf("unexpected request header %s: %v (the request may carry no identifier)", k, hdr[k])
		}
	}
	if url != "/manifest.json" {
		t.Errorf("request URL = %q, want the bare path with no query", url)
	}
}

func TestFetchRefusesInsecureBaseURLs(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"http://updates.example.invalid", "ftp://x.example", "https://u:p@x.example", "https://x.example?a=b"} {
		if _, err := datasync.NewFetcher(u); err == nil {
			t.Errorf("NewFetcher(%q) accepted", u)
		}
		f := &datasync.Fetcher{BaseURL: u}
		if _, err := f.Manifest(context.Background()); err == nil {
			t.Errorf("Manifest from %q accepted", u)
		}
	}
}

// The default client verifies certificates: the httptest certificate is not
// trusted, so talking to it without the test client must fail.
func TestFetchVerifiesTLS(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	srv.set("manifest.json", []byte(`{}`))
	f := &datasync.Fetcher{BaseURL: srv.URL, Timeout: 3 * time.Second}
	if _, err := f.Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Fatalf("an untrusted certificate was accepted: %v", err)
	}
}

func TestFetchFollowsHTTPSRedirectsButNeverHTTP(t *testing.T) {
	t.Parallel()
	insecure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the plain-http server was contacted: %s", r.URL)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer insecure.Close()

	srv := newServer(t)
	srv.setHandler(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/manifest.json":
			http.Redirect(w, r, "/moved/manifest.json", http.StatusFound)
		case "/moved/manifest.json":
			if r.Header.Get("Referer") != "" {
				t.Errorf("Referer sent on redirect: %q", r.Header.Get("Referer"))
			}
			_, _ = w.Write([]byte(`{"moved":true}`))
		case "/bundle-http.json":
			http.Redirect(w, r, insecure.URL+"/x.json", http.StatusFound)
		case "/loop.json":
			http.Redirect(w, r, "/loop.json", http.StatusFound)
		}
	})
	f := srv.fetcher()

	got, err := f.Manifest(context.Background())
	if err != nil || string(got) != `{"moved":true}` {
		t.Fatalf("https to https redirect: %q, %v", got, err)
	}
	_, err = f.Bundle(context.Background(), "bundle-http.json", 10)
	if err == nil || !errors.Is(err, datasync.ErrFetch) || !strings.Contains(err.Error(), "https only") {
		t.Fatalf("redirect to http was not refused: %v", err)
	}
	if _, err := f.Bundle(context.Background(), "loop.json", 10); !errors.Is(err, datasync.ErrFetch) {
		t.Fatalf("redirect loop was followed: %v", err)
	}
}

func TestFetchRejectsOversizeReplies(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	big := bytes.Repeat([]byte("a"), datasync.MaxManifestBytes+1)
	srv.set("manifest.json", big) // Content-Length is set by net/http
	if _, err := srv.fetcher().Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Fatalf("oversize manifest with Content-Length accepted: %v", err)
	}
	// Chunked reply without a Content-Length: the reader must cut it off.
	srv.setHandler(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		for i := 0; i < 200; i++ {
			if _, err := w.Write(bytes.Repeat([]byte("b"), 4096)); err != nil {
				return
			}
			fl.Flush()
		}
	})
	if _, err := srv.fetcher().Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Fatalf("oversize chunked manifest accepted: %v", err)
	}
	// A bundle must be exactly the signed size.
	srv.setHandler(nil)
	srv.set("knowledge-1.json", bytes.Repeat([]byte("c"), 101))
	if _, err := srv.fetcher().Bundle(context.Background(), "knowledge-1.json", 100); !errors.Is(err, datasync.ErrFetch) {
		t.Errorf("bundle longer than signed size accepted: %v", err)
	}
	srv.set("knowledge-1.json", bytes.Repeat([]byte("c"), 99))
	if _, err := srv.fetcher().Bundle(context.Background(), "knowledge-1.json", 100); !errors.Is(err, datasync.ErrFetch) {
		t.Errorf("bundle shorter than signed size accepted: %v", err)
	}
	srv.set("knowledge-1.json", bytes.Repeat([]byte("c"), 100))
	if b, err := srv.fetcher().Bundle(context.Background(), "knowledge-1.json", 100); err != nil || len(b) != 100 {
		t.Errorf("exact size rejected: %v", err)
	}
	if _, err := srv.fetcher().Bundle(context.Background(), "../x.json", 100); err == nil {
		t.Error("a bundle name with a path was accepted")
	}
	if _, err := srv.fetcher().Bundle(context.Background(), "knowledge-1.json", datasync.MaxBundleBytes+1); err == nil {
		t.Error("a bundle size above the hard limit was accepted")
	}
}

func TestFetchTimesOutOnSlowServers(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	slow := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}
	srv.setHandler(slow)
	f := srv.fetcher()
	f.Timeout = 150 * time.Millisecond
	start := time.Now()
	if _, err := f.Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Fatalf("a hanging server was not cut off: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}

	// A body that drips forever is cut off by the same deadline.
	srv.setHandler(func(w http.ResponseWriter, r *http.Request) {
		fl := w.(http.Flusher)
		for {
			select {
			case <-r.Context().Done():
				return
			case <-time.After(20 * time.Millisecond):
				if _, err := w.Write([]byte("x")); err != nil {
					return
				}
				fl.Flush()
			}
		}
	})
	start = time.Now()
	if _, err := f.Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Fatalf("a dripping body was not cut off: %v", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}

	// A caller deadline shorter than the fetcher's wins.
	srv.setHandler(slow)
	f.Timeout = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := f.Manifest(ctx); err == nil {
		t.Fatal("context deadline ignored")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %v", d)
	}
}

func TestFetchRejectsErrorStatuses(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	if _, err := srv.fetcher().Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) { // 404
		t.Errorf("404 accepted: %v", err)
	}
	srv.setHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	if _, err := srv.fetcher().Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Errorf("500 accepted: %v", err)
	}
	srv.setHandler(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	if _, err := srv.fetcher().Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Errorf("204 accepted: %v", err)
	}
}

func TestFetchSurvivesAClosedServer(t *testing.T) {
	t.Parallel()
	srv := newServer(t)
	f := srv.fetcher()
	srv.Close()
	if _, err := f.Manifest(context.Background()); !errors.Is(err, datasync.ErrFetch) {
		t.Fatalf("closed server: %v", err)
	}
}
