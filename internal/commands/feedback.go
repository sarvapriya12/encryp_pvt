package commands

import (
	"context"
	"errors"
	"flag"
	"os"

	"encrypinv/internal/feedback"
	"encrypinv/internal/utils"
)

// feedbackCommand wires the user-triggered review into the CLI. It holds no
// network code: that lives in internal/feedback, the only package (besides the
// future datasync) the rule test allows to use it.
func feedbackCommand() Command {
	const usage = `Usage: encrypp-inv feedback [--rating good|okay|bad] [--comment text] [--yes]
       encrypp-inv feedback --delete RECEIPT [--yes]

Send a short review. Nothing is sent until you have seen the exact request and
confirmed it (or passed --yes). The review is a rating and an optional comment
of up to 1000 characters; no version, contact details or identifiers are sent.
Do not put secrets or personal data in the comment.

On a terminal the command asks for anything you did not pass as a flag. Without
a terminal, --rating and --yes are required.

Flags:
  --rating good|okay|bad   your rating
  --comment text           optional comment (max 1000 characters)
  --yes                    skip the confirmation question (the preview is still printed)
  --delete RECEIPT         delete a review you sent earlier, using the receipt id printed then

Exit codes: 0 sent (or declined, or deleted), 1 receipt not found, 2 usage error, 3 failure (a link to
the project's public issue page is printed instead, when one is configured).

See PRIVACY.md for what is stored, for how long, and what could not be verified.`
	return Command{
		Name: "feedback", Summary: "send a review you have previewed and confirmed", Usage: usage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fs := flag.NewFlagSet("feedback", flag.ContinueOnError)
			rating := fs.String("rating", "", "good, okay or bad")
			comment := fs.String("comment", "", "optional comment")
			yes := fs.Bool("yes", false, "skip the confirmation question")
			del := fs.String("delete", "", "delete the review with this receipt id")
			pos, err := parse(fs, args, usage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) > 0 {
				return usageErrorf("feedback takes no arguments, got %q", pos[0])
			}
			commentSet := false
			fs.Visit(func(f *flag.Flag) {
				if f.Name == "comment" {
					commentSet = true
				}
			})
			cfg, err := feedback.LoadConfig(env.Getenv)
			if err != nil {
				return err
			}
			f, _ := env.Stdin.(*os.File)
			err = feedback.Run(ctx, feedback.Options{
				In: env.Stdin, Out: env.Stdout, Err: env.Stderr,
				Interactive: f != nil && utils.IsTerminal(f),
				Rating:      *rating, Comment: *comment, CommentSet: commentSet,
				Yes: *yes, Delete: *del,
				Client: feedback.NewClient(cfg),
			})
			var u *feedback.UsageError
			switch {
			case errors.As(err, &u):
				return &UsageError{Msg: u.Msg}
			case errors.Is(err, feedback.ErrNotFound):
				return &FindingsError{Msg: err.Error()}
			}
			return err
		},
	}
}
