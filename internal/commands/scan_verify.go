package commands

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/verify"
)

// proofEnv is what the external proof engine gets from this process's
// environment: what a tool chain needs to start, and nothing else.
var proofEnv = []string{"PATH", "HOME", "USERPROFILE", "SystemRoot", "TEMP", "TMP", "TMPDIR", "LOCALAPPDATA", "GOROOT", "GOPATH", "GOCACHE"}

// applyProofs raises findings to "verified" from evidence files and, when the
// user names one, from runs of a proof engine. prefix is what scan put in front
// of the finding paths; evidence is matched against paths below root.
func applyProofs(ctx context.Context, env *Env, kb *knowledge.KB, root, prefix, evidenceDir, binary string, fs []finding.Finding) error {
	if evidenceDir == "" && binary == "" {
		return nil
	}
	opts := verify.Options{SameAlgorithm: func(a, b string) bool {
		x, okA := kb.Resolve(a)
		y, okB := kb.Resolve(b)
		return okA && okB && x.ID == y.ID
	}}
	read := func(p string) ([]byte, error) {
		return os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
	}
	if evidenceDir != "" {
		ix, rejects, err := verify.LoadDir(evidenceDir, opts)
		if err != nil {
			return usageErrorf("cannot read --evidence-dir: %v", err)
		}
		for _, r := range rejects {
			fmt.Fprintf(env.Stderr, "warning: evidence ignored: %s: %s\n", r.File, r.Reason)
		}
		plain := make([]finding.Finding, len(fs))
		copy(plain, fs)
		for i := range plain {
			plain[i].File = strings.TrimPrefix(plain[i].File, prefixSlash(prefix))
		}
		rep := verify.Upgrade(plain, read, ix)
		if len(rep.UnbackedVerified) > 0 {
			return errors.New("internal error: a finding is marked verified without evidence")
		}
		for _, a := range rep.Upgraded {
			fs[a.Index].Evidence, fs[a.Index].Detail = plain[a.Index].Evidence, plain[a.Index].Detail
		}
		for _, s := range rep.Skipped {
			fmt.Fprintf(env.Stderr, "note: not verified: %s %s: %s\n", s.File, s.Function, s.Reason)
		}
		fmt.Fprintf(env.Stderr, "evidence: %d file(s) accepted, %d finding(s) verified\n", ix.Len(), len(rep.Upgraded))
	}
	if binary == "" {
		return nil
	}
	if st, err := os.Stat(binary); err != nil || st.IsDir() {
		return usageErrorf("--verify-with %s is not a program file", binary)
	}
	external := verify.External{Binary: binary, Options: opts}
	for _, k := range proofEnv {
		if v := env.Getenv(k); v != "" {
			external.Env = append(external.Env, k+"="+v)
		}
	}
	for i := range fs {
		if fs[i].Evidence == verify.EvidenceVerified {
			continue
		}
		if _, ok := verify.ProveHint(fs[i]); !ok {
			continue
		}
		plain := fs[i]
		plain.File = strings.TrimPrefix(plain.File, prefixSlash(prefix))
		v, err := external.Prove(ctx, root, plain, read)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			fmt.Fprintf(env.Stderr, "note: not verified: %s %s: %v\n", plain.File, plain.Function, err)
			continue
		}
		verify.Apply(&fs[i], *v)
	}
	return nil
}

func prefixSlash(prefix string) string {
	if prefix == "" {
		return ""
	}
	return prefix + "/"
}

// writeVerified shows what each verified finding was proved to be.
func writeVerified(w io.Writer, fs []finding.Finding) {
	header := false
	for _, f := range fs {
		if f.Evidence != verify.EvidenceVerified {
			continue
		}
		if !header {
			fmt.Fprintln(w, "\nVERIFIED")
			header = true
		}
		fmt.Fprintf(w, "%s:%d %s: %s\n", f.File, f.Line, f.Function, f.Detail)
	}
}
