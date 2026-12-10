package commands

import (
	"errors"
	"flag"
	"io"
)

var flagHelp = errors.New("help requested")

// parse parses args with fs, accepting flags before, between and after
// positional arguments (the standard library stops at the first non-flag).
// It returns the positional arguments.
func parse(fs *flag.FlagSet, args []string, usage string, out io.Writer) ([]string, error) {
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	var positional []string
	for {
		err := fs.Parse(args)
		if errors.Is(err, flag.ErrHelp) {
			_, _ = io.WriteString(out, usage+"\n")
			return nil, flagHelp
		}
		if err != nil {
			return nil, &UsageError{Msg: err.Error()}
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		if rest[0] == "--" {
			return append(positional, rest[1:]...), nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}
