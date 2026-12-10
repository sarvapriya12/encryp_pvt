package feedback

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits shared with the Worker (deploy/feedback-worker/src/logic.ts).
const (
	// MaxCommentRunes is the longest comment, counted in Unicode code points.
	MaxCommentRunes = 1000
	// MaxBodyBytes is the largest request body the client will build. The
	// Worker rejects anything larger. 1000 code points encode to at most 6000
	// bytes of JSON (control characters become \u00XX), so 8 KiB is ample.
	MaxBodyBytes = 8 * 1024
)

// Rating is the only required field.
type Rating string

// The three allowed ratings.
const (
	Good Rating = "good"
	Okay Rating = "okay"
	Bad  Rating = "bad"
)

// Payload is everything a review contains: a rating and an optional comment.
// There is deliberately no version, contact, identifier or timestamp field.
type Payload struct {
	Rating  Rating `json:"rating"`
	Comment string `json:"comment,omitempty"`
}

// ParseRating accepts good, okay or bad (any case, surrounding space ignored).
func ParseRating(s string) (Rating, error) {
	switch Rating(strings.ToLower(strings.TrimSpace(s))) {
	case Good:
		return Good, nil
	case Okay:
		return Okay, nil
	case Bad:
		return Bad, nil
	}
	return "", fmt.Errorf("rating must be good, okay or bad, got %q", s)
}

// NormalizeComment trims the comment, folds line endings to "\n" and rejects
// invalid UTF-8, control characters other than newline and tab, and anything
// longer than MaxCommentRunes code points.
func NormalizeComment(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("the comment is not valid UTF-8")
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.TrimSpace(s)
	for _, r := range s {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return "", fmt.Errorf("the comment contains a control character (U+%04X)", r)
		}
	}
	if n := utf8.RuneCountInString(s); n > MaxCommentRunes {
		return "", fmt.Errorf("the comment is %d characters long; the limit is %d. Shorten it and try again", n, MaxCommentRunes)
	}
	return s, nil
}

// NewPayload validates and builds a payload.
func NewPayload(rating, comment string) (Payload, error) {
	r, err := ParseRating(rating)
	if err != nil {
		return Payload{}, err
	}
	c, err := NormalizeComment(comment)
	if err != nil {
		return Payload{}, err
	}
	return Payload{Rating: r, Comment: c}, nil
}

// Marshal returns the exact request body: compact JSON, no HTML escaping, no
// trailing newline. The preview shows these bytes and the client sends these
// bytes, so what the user confirms is what leaves the machine.
func (p Payload) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(p); err != nil {
		return nil, err
	}
	b := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if len(b) > MaxBodyBytes {
		return nil, fmt.Errorf("the request body is %d bytes; the limit is %d", len(b), MaxBodyBytes)
	}
	return b, nil
}
