package datasync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// ErrDownload means a downloaded file is not what the signed description says.
var ErrDownload = errors.New("download does not match what was signed")

// Document downloads a small file (a signed description): at most limit bytes.
func (f *Fetcher) Document(ctx context.Context, name string, limit int64) ([]byte, error) {
	if limit <= 0 || limit > MaxManifestBytes {
		limit = MaxManifestBytes
	}
	return f.get(ctx, name, limit, false)
}

// File downloads a large file whose size and SHA-256 are known from a verified
// signed description. It must have exactly that size and hash. progress, if
// given, is called with the bytes read so far and the total.
func (f *Fetcher) File(ctx context.Context, name string, size int64, sum string, progress func(done, total int64)) ([]byte, error) {
	if _, err := CheckBaseURL(f.BaseURL); err != nil {
		return nil, err
	}
	if !fileNameRE.MatchString(name) {
		return nil, fmt.Errorf("%w: bad file name", ErrFetch)
	}
	if size < 1 || size > MaxDownloadBytes {
		return nil, fmt.Errorf("%w: bad file size", ErrFetch)
	}
	long := *f
	long.Timeout = DownloadBudget
	cl := long.client()
	ctx, cancel := context.WithTimeout(ctx, cl.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(f.BaseURL, "/")+"/"+url.PathEscape(name), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFetch, err)
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFetch, unwrapURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: the server answered HTTP %d for %s", ErrFetch, resp.StatusCode, name)
	}
	if resp.ContentLength > size {
		return nil, fmt.Errorf("%w: %s is %d bytes, the signed description says %d", ErrFetch, name, resp.ContentLength, size)
	}
	body := make([]byte, 0, size)
	buf := make([]byte, downloadChunk)
	for int64(len(body)) <= size {
		n, rerr := resp.Body.Read(buf)
		body = append(body, buf[:n]...)
		if progress != nil && int64(len(body)) <= size {
			progress(int64(len(body)), size)
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, fmt.Errorf("%w: reading %s: %v", ErrFetch, name, unwrapURLError(rerr))
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: reading %s: %v", ErrFetch, name, err)
	}
	if int64(len(body)) != size {
		return nil, fmt.Errorf("%w: %s is not %d bytes", ErrDownload, name, size)
	}
	if got := sha256.Sum256(body); hex.EncodeToString(got[:]) != sum {
		return nil, fmt.Errorf("%w: SHA-256 of %s differs", ErrDownload, name)
	}
	return body, nil
}
