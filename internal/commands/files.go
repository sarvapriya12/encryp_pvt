package commands

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"text/tabwriter"

	"encrypinv/internal/core/walk"
)

func filesCommand() Command {
	const usage = `Usage: encryp-inv files [<path>] [flags]

List and classify the files of a repository (default path: current directory).
Each file shows its language, kind (source, manifest, config, key, doc, other),
context (normal, test, vendored) and, if it was skipped, why.

Flags:
  --json              print JSON instead of a table
  --workers N         classification workers (default: CPU count, at most 8); the output does not depend on it
  --max-size BYTES    skip files larger than this as too-large (default 1048576; 0 means the default, -1 no cap)
  --no-git            do not use 'git ls-files'; use the built-in .gitignore matcher
  --no-ignore         ignore no ignore files at all (still skips .git)
  --follow-symlinks   follow symlinks that stay inside the path (default: list them as skipped)

Ignore rules: .gitignore (via git when the path is the top of a work tree and
git is installed, otherwise the built-in matcher) and .encrypinvignore files,
which use the same syntax and can only add exclusions.`
	return Command{
		Name: "files", Summary: "list and classify the files of a repository", Usage: usage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fset := flag.NewFlagSet("files", flag.ContinueOnError)
			asJSON := fset.Bool("json", false, "print JSON")
			workers := fset.Int("workers", 0, "classification workers")
			maxSize := fset.Int64("max-size", 0, "size cap in bytes")
			noGit := fset.Bool("no-git", false, "do not use git")
			noIgnore := fset.Bool("no-ignore", false, "ignore no ignore files")
			follow := fset.Bool("follow-symlinks", false, "follow symlinks inside the path")
			pos, err := parse(fset, args, usage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) > 1 {
				return usageErrorf("files takes one path, got %d", len(pos))
			}
			if *workers < 0 {
				return usageErrorf("--workers must not be negative")
			}
			if *maxSize < -1 {
				return usageErrorf("--max-size must be -1, 0 or a size in bytes")
			}
			root := "."
			if len(pos) == 1 {
				root = pos[0]
			}
			opts := walk.Options{
				MaxFileSize: *maxSize, Workers: *workers,
				FollowSymlinks: *follow, NoIgnore: *noIgnore,
			}
			if *noGit {
				opts.Git = walk.GitOff
			}
			res, err := walk.Walk(ctx, root, opts)
			if err != nil {
				if errors.Is(err, fs.ErrNotExist) || errors.Is(err, walk.ErrNotDirectory) {
					return usageErrorf("%s", describePathError(root, err))
				}
				return err
			}
			for _, w := range res.Warnings {
				fmt.Fprintf(env.Stderr, "warning: %s\n", w)
			}
			if *asJSON {
				enc := json.NewEncoder(env.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(res)
			}
			return writeFilesTable(env, res)
		},
	}
}

func describePathError(root string, err error) string {
	if errors.Is(err, walk.ErrNotDirectory) {
		return fmt.Sprintf("%s is not a directory", root)
	}
	return fmt.Sprintf("%s does not exist", root)
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func writeFilesTable(env *Env, res *walk.Result) error {
	tw := tabwriter.NewWriter(env.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, "PATH\tLANG\tKIND\tCONTEXT\tSIZE\tSKIPPED")
	for _, f := range res.Files {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", f.RelPath, f.Lang, f.Kind, f.Context, f.Size, dash(f.SkipReason))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	reasons := make([]string, 0, len(res.Stats.Skipped))
	for r := range res.Stats.Skipped {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		parts = append(parts, fmt.Sprintf("%s=%d", r, res.Stats.Skipped[r]))
	}
	skipped := "none"
	if len(parts) > 0 {
		skipped = strings.Join(parts, " ")
	}
	_, err := fmt.Fprintf(env.Stdout, "\n%d files (source: %s); skipped: %s", res.Stats.Files, res.Stats.Source, skipped)
	if err == nil && res.Stats.Missing > 0 {
		_, err = fmt.Fprintf(env.Stdout, "; missing from disk: %d", res.Stats.Missing)
	}
	if err == nil {
		_, err = fmt.Fprintln(env.Stdout)
	}
	return err
}
