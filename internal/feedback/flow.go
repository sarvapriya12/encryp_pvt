package feedback

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// UsageError means the user invoked the command wrongly (exit code 2).
type UsageError struct{ Msg string }

func (e *UsageError) Error() string { return e.Msg }

// Options is one invocation of the feedback command. All I/O is injected.
type Options struct {
	In  io.Reader // answers to prompts
	Out io.Writer // result: thank-you, receipt id (stdout)
	Err io.Writer // dialogue: warning, preview, prompts, failures (stderr)

	// Interactive is true when In is a terminal. Without it, a rating flag
	// and Yes are mandatory and nothing is prompted.
	Interactive bool

	Rating     string // value of --rating, "" if not given
	Comment    string // value of --comment
	CommentSet bool   // --comment was given (even if empty)
	Yes        bool   // --yes: skip the confirmation question
	Delete     string // --delete RECEIPT: remove an earlier review instead

	Client *Client
}

const secretsWarning = "Please do not include secrets, passwords, keys, personal data or code you do not want\nto share. The comment is sent as written and stored until you delete it or 12 months pass."

// Run executes the command. It returns nil when the review was sent, when
// the user declined (nothing is sent), or when a deletion succeeded. Failures
// to send return an error after printing the fallback link.
func Run(ctx context.Context, o Options) error {
	if o.Delete != "" {
		return runDelete(ctx, o)
	}
	if !o.Interactive && (o.Rating == "" || !o.Yes) {
		return &UsageError{Msg: "without a terminal, feedback needs --rating good|okay|bad and --yes (nothing is sent without explicit confirmation)"}
	}
	in := bufio.NewReader(io.LimitReader(o.In, 1<<20))

	fmt.Fprintln(o.Err, secretsWarning)
	fmt.Fprintln(o.Err)

	// Rating.
	var rating Rating
	if o.Rating != "" {
		r, err := ParseRating(o.Rating)
		if err != nil {
			return &UsageError{Msg: err.Error()}
		}
		rating = r
	} else {
		r, err := askRating(in, o.Err)
		if err != nil {
			return err
		}
		rating = r
	}

	// Comment.
	var comment string
	switch {
	case o.CommentSet:
		c, err := NormalizeComment(o.Comment)
		if err != nil {
			return &UsageError{Msg: err.Error()}
		}
		comment = c
	case o.Interactive:
		c, err := askComment(in, o.Err)
		if err != nil {
			return err
		}
		comment = c
	}

	p := Payload{Rating: rating, Comment: comment}
	body, err := p.Marshal()
	if err != nil {
		return &UsageError{Msg: err.Error()}
	}
	if err := o.Client.Config.Check(); err != nil {
		return failed(o, err)
	}

	preview(o, body)
	if !o.Yes {
		ok, err := confirm(in, o.Err, "Send this review?")
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(o.Err, "Nothing was sent.")
			return nil
		}
	}

	receipt, err := o.Client.Send(ctx, body)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return failed(o, err)
	}
	if o.Client.Config.LinkIsReal() {
		fmt.Fprintf(o.Out, "Thank you for the review. For more detail you can leave feedback here: %s\n", o.Client.Config.DiscussionsURL)
	} else {
		fmt.Fprintln(o.Out, "Thank you for the review.")
	}
	fmt.Fprintf(o.Out, "Receipt id: %s\n", receipt)
	fmt.Fprintf(o.Out, "Keep it if you may want to delete this review later: encrypp-inv feedback --delete %s\n", receipt)
	return nil
}

func runDelete(ctx context.Context, o Options) error {
	if o.Rating != "" || o.CommentSet {
		return &UsageError{Msg: "--delete cannot be combined with --rating or --comment"}
	}
	if !ValidReceipt(o.Delete) {
		return &UsageError{Msg: "the receipt id must be 32 lower-case hexadecimal characters"}
	}
	if !o.Interactive && !o.Yes {
		return &UsageError{Msg: "without a terminal, --delete needs --yes"}
	}
	if err := o.Client.Config.Check(); err != nil {
		return failed(o, err)
	}
	fmt.Fprintf(o.Err, "This will send one request and nothing else:\n\n  DELETE %s\n\nThe receipt id is the only data in it.\n\n", o.Client.DeleteURL(o.Delete))
	if !o.Yes {
		in := bufio.NewReader(io.LimitReader(o.In, 1<<20))
		ok, err := confirm(in, o.Err, "Delete this review?")
		if err != nil {
			return err
		}
		if !ok {
			fmt.Fprintln(o.Err, "Nothing was sent.")
			return nil
		}
	}
	if err := o.Client.Delete(ctx, o.Delete); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if errors.Is(err, ErrNotFound) {
			return err
		}
		return failed(o, err)
	}
	fmt.Fprintln(o.Out, "The review was deleted. The database keeps no copy of it, except that the hosting provider's own point-in-time recovery may hold it for up to 7 days (see PRIVACY.md).")
	return nil
}

// failed prints the fallback and returns an error for exit code 3.
func failed(o Options, err error) error {
	if errors.Is(err, ErrNotConfigured) {
		fmt.Fprintln(o.Err, "Feedback is not set up in this build, so nothing was sent.")
	} else {
		fmt.Fprintf(o.Err, "The request could not be completed: %v\n", err)
	}
	// A link is printed only when it points somewhere real; a template or
	// reserved address would send people to a page that does not exist.
	if o.Client.Config.LinkIsReal() {
		fmt.Fprintf(o.Err, "You can leave feedback here instead: %s\n", o.Client.Config.DiscussionsURL)
	}
	return fmt.Errorf("feedback was not sent: %w", err)
}

// preview prints the destination and the exact body on its own line.
func preview(o Options, body []byte) {
	fmt.Fprintf(o.Err, "This is exactly what will be sent (%d bytes of body):\n\n", len(body))
	fmt.Fprintf(o.Err, "  POST %s\n  Content-Type: application/json\n  %s: <proof of work computed from the body; no other data>\n\n", o.Client.ReviewURL(), PoWHeader)
	fmt.Fprintf(o.Err, "%s%s\n\n", BodyMarker, body)
	fmt.Fprintln(o.Err, "No version, contact details, identifiers or technical data are included. The server")
	fmt.Fprintln(o.Err, "sees your IP address as part of the connection; the service does not store it, but")
	fmt.Fprintln(o.Err, "Cloudflare's network handles the connection (see PRIVACY.md).")
	fmt.Fprintln(o.Err)
}

// BodyMarker prefixes the line that holds the exact body in the preview.
// Tests (and anyone scripting) can find the bytes by this prefix.
const BodyMarker = "  body: "

func askRating(in *bufio.Reader, out io.Writer) (Rating, error) {
	for tries := 0; tries < 3; tries++ {
		fmt.Fprint(out, "How was your experience? [1] good  [2] okay  [3] bad: ")
		line, err := readLine(in)
		if err != nil {
			return "", noInputIsUsage(err)
		}
		switch strings.TrimSpace(line) {
		case "1":
			return Good, nil
		case "2":
			return Okay, nil
		case "3":
			return Bad, nil
		}
		if r, err := ParseRating(line); err == nil {
			return r, nil
		}
		fmt.Fprintln(out, "Please answer 1, 2, 3, good, okay or bad.")
	}
	return "", &UsageError{Msg: "no valid rating given"}
}

func askComment(in *bufio.Reader, out io.Writer) (string, error) {
	for tries := 0; tries < 3; tries++ {
		fmt.Fprintf(out, "Comment (optional, one line, up to %d characters; Enter to skip): ", MaxCommentRunes)
		line, err := readLine(in)
		if err != nil {
			return "", noInputIsUsage(err)
		}
		c, err := NormalizeComment(line)
		if err != nil {
			fmt.Fprintf(out, "%v\n", err)
			continue
		}
		return c, nil
	}
	return "", &UsageError{Msg: "no valid comment given"}
}

func confirm(in *bufio.Reader, out io.Writer, question string) (bool, error) {
	fmt.Fprintf(out, "%s [y/N]: ", question)
	line, err := readLine(in)
	if err != nil {
		if errors.Is(err, errNoInput) {
			fmt.Fprintln(out)
			return false, nil // no answer is a no
		}
		return false, err
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true, nil
	}
	return false, nil
}

var errNoInput = errors.New("no input (end of input reached)")

func readLine(in *bufio.Reader) (string, error) {
	s, err := in.ReadString('\n')
	if err != nil && s == "" {
		if errors.Is(err, io.EOF) {
			return "", errNoInput
		}
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

func noInputIsUsage(err error) error {
	if errors.Is(err, errNoInput) {
		return &UsageError{Msg: "input ended before the questions were answered; pass --rating and --yes to run without prompts"}
	}
	return err
}
