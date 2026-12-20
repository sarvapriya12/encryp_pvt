package commands

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"runtime"
	"runtime/debug"
)

type versionInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit,omitempty"`
	Go      string `json:"go"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

// buildVersion prefers the version stamped by -ldflags. Builds made with
// `go install` have no stamp, so it falls back to the module build info.
func buildVersion(stamped string) versionInfo {
	v := versionInfo{Version: stamped, Go: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
	if info, ok := debug.ReadBuildInfo(); ok {
		if v.Version == "" && info.Main.Version != "" && info.Main.Version != "(devel)" {
			v.Version = info.Main.Version
		}
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				v.Commit = s.Value
			}
		}
	}
	if v.Version == "" {
		v.Version = "dev"
	}
	return v
}

func versionCommand() Command {
	const usage = "Usage: encrypp-inv version [--json]\n\nPrint the version, commit and Go version."
	return Command{
		Name: "version", Summary: "print version information", Usage: usage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fs := flag.NewFlagSet("version", flag.ContinueOnError)
			asJSON := fs.Bool("json", false, "print JSON")
			pos, err := parse(fs, args, usage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) > 0 {
				return usageErrorf("version takes no arguments, got %q", pos[0])
			}
			v := buildVersion(env.Version)
			if *asJSON {
				enc := json.NewEncoder(env.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(v)
			}
			fmt.Fprintf(env.Stdout, "encrypp-inv %s (%s/%s, %s)", v.Version, v.OS, v.Arch, v.Go)
			if v.Commit != "" {
				fmt.Fprintf(env.Stdout, " commit %s", v.Commit)
			}
			fmt.Fprintln(env.Stdout)
			return nil
		},
	}
}
