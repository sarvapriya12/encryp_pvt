package feedback

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

const (
	// RequestTimeout bounds one whole request, including reading the reply.
	RequestTimeout = 15 * time.Second
	// maxReplyBytes caps what the client reads back from the server.
	maxReplyBytes = 64 * 1024
	userAgent     = "encryp-inv" // generic on purpose: no version, no platform
	feedbackPath  = "/v1/feedback"
)

var receiptRE = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ValidReceipt reports whether s looks like a receipt id (32 lower-case hex).
func ValidReceipt(s string) bool { return receiptRE.MatchString(s) }

// ErrNotFound means the server has no review with that receipt id.
var ErrNotFound = errors.New("no review with that receipt id was found (it may already be deleted or past its retention period)")

// SendError describes a refusal or failure from the server.
type SendError struct {
	Status int    // HTTP status, 0 if none
	Code   string // server error code, if any
	Err    error
}

func (e *SendError) Error() string {
	switch {
	case e.Err != nil:
		return e.Err.Error()
	case e.Code != "":
		return fmt.Sprintf("the server refused the request (HTTP %d, %s)", e.Status, e.Code)
	default:
		return fmt.Sprintf("the server refused the request (HTTP %d)", e.Status)
	}
}

func (e *SendError) Unwrap() error { return e.Err }

// Client sends reviews. HTTP and Now are injectable for tests.
type Client struct {
	HTTP   *http.Client
	Config Config
	Now    func() time.Time
	// PoWBits is the difficulty to start with; zero means DefaultPoWBits.
	PoWBits int
}

// NewClient returns a client with the production timeout, redirects disabled
// (a redirect must never forward the review elsewhere) and no proxy
// credentials beyond what the environment already provides.
func NewClient(cfg Config) *Client {
	return &Client{
		HTTP: &http.Client{
			Timeout: RequestTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		Config: cfg,
		Now:    time.Now,
	}
}

// ReviewURL is where a review is posted.
func (c *Client) ReviewURL() string { return c.Config.Endpoint + feedbackPath }

// DeleteURL is where a deletion request goes.
func (c *Client) DeleteURL(receipt string) string { return c.ReviewURL() + "/" + receipt }

type reply struct {
	Receipt string `json:"receipt"`
	Deleted bool   `json:"deleted"`
	Error   string `json:"error"`
	MinBits int    `json:"min_bits"`
}

// Send posts body (the exact bytes shown in the preview) and returns the
// receipt id. If the server asks for a harder proof of work it solves it once
// more and retries a single time, within MaxPoWBits.
func (c *Client) Send(ctx context.Context, body []byte) (string, error) {
	if err := c.Config.Check(); err != nil {
		return "", &SendError{Err: err}
	}
	if len(body) > MaxBodyBytes {
		return "", &SendError{Err: fmt.Errorf("the request body is %d bytes; the limit is %d", len(body), MaxBodyBytes)}
	}
	nbits := c.PoWBits
	if nbits == 0 {
		nbits = DefaultPoWBits
	}
	for attempt := 0; ; attempt++ {
		pow, err := SolvePoW(ctx, body, c.Now().Unix(), nbits)
		if err != nil {
			return "", err
		}
		status, rep, err := c.do(ctx, http.MethodPost, c.ReviewURL(), body, pow)
		if err != nil {
			return "", &SendError{Err: err}
		}
		if status == http.StatusCreated {
			if !ValidReceipt(rep.Receipt) {
				return "", &SendError{Status: status, Err: errors.New("the server accepted the review but returned no valid receipt id")}
			}
			return rep.Receipt, nil
		}
		if attempt == 0 && status == http.StatusBadRequest && rep.Error == "pow_too_easy" &&
			rep.MinBits > nbits && rep.MinBits <= MaxPoWBits {
			nbits = rep.MinBits
			continue
		}
		return "", &SendError{Status: status, Code: rep.Error}
	}
}

// Delete asks the server to remove the review with this receipt id.
func (c *Client) Delete(ctx context.Context, receipt string) error {
	if err := c.Config.Check(); err != nil {
		return &SendError{Err: err}
	}
	if !ValidReceipt(receipt) {
		return &SendError{Err: errors.New("the receipt id must be 32 lower-case hexadecimal characters")}
	}
	status, rep, err := c.do(ctx, http.MethodDelete, c.DeleteURL(receipt), nil, "")
	if err != nil {
		return &SendError{Err: err}
	}
	switch {
	case status == http.StatusOK && rep.Deleted:
		return nil
	case status == http.StatusNotFound:
		return ErrNotFound
	}
	return &SendError{Status: status, Code: rep.Error}
}

func (c *Client) do(ctx context.Context, method, url string, body []byte, pow string) (int, reply, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return 0, reply{}, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if pow != "" {
		req.Header.Set(PoWHeader, pow)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, reply{}, ctx.Err()
		}
		return 0, reply{}, fmt.Errorf("could not reach the feedback server: %s", scrub(err, url))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes+1))
	if err != nil {
		return 0, reply{}, fmt.Errorf("reading the server reply: %w", err)
	}
	if len(raw) > maxReplyBytes {
		return 0, reply{}, errors.New("the server reply is larger than expected; ignoring it")
	}
	var rep reply
	_ = json.Unmarshal(raw, &rep) // a non-JSON reply just leaves rep empty
	return resp.StatusCode, rep, nil
}

// scrub removes the request URL from a transport error so a receipt id in a
// delete URL is not echoed into logs; the host stays, which the user knows.
func scrub(err error, url string) string {
	msg := err.Error()
	if i := strings.LastIndex(url, "/"); i > 0 {
		msg = strings.ReplaceAll(msg, url, url[:i]+"/...")
	}
	return msg
}
