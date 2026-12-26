package core_test

import (
	"bytes"
	"context"
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

// Characterization tests pin what the scanner does today, byte for byte, so a
// restructuring of the engine cannot change it unnoticed.
//
// A case is a directory testdata/char/<suite>/<case>/ holding src/ (the files
// to scan) and expected.json (the whole findings document). The files are
// copied to a temporary directory first, so the path of the repository does
// not influence the result. A case whose name ends in "-neg" is the negative
// twin of the case before it: the same names with the link removed; it must
// report nothing that depends on the link (its golden says exactly what).
//
// To (re)write the goldens after a deliberate change: go test ./tests/core -run Characterization -update-char
var charUpdate = flag.Bool("update-char", false, "rewrite the characterization goldens")

func TestCharacterization(t *testing.T) {
	root := filepath.Join("testdata", "char")
	var cases []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && d.Name() == "src" {
			cases = append(cases, filepath.Dir(p))
		}
		return nil
	})
	sort.Strings(cases)
	if len(cases) == 0 {
		t.Skip("no characterization cases yet")
	}
	for _, dir := range cases {
		name, _ := filepath.Rel(root, dir)
		t.Run(filepath.ToSlash(name), func(t *testing.T) {
			t.Parallel()
			tmp := t.TempDir()
			src := filepath.Join(dir, "src")
			err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				rel, _ := filepath.Rel(src, p)
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				out := filepath.Join(tmp, rel)
				if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
					return err
				}
				return os.WriteFile(out, b, 0o644)
			})
			if err != nil {
				t.Fatal(err)
			}
			res, err := scan.Run(context.Background(), tmp, resolveKB(t), scan.DefaultReaders(), scan.Options{
				Walk: walk.Options{Git: walk.GitOff},
			})
			if err != nil {
				t.Fatal(err)
			}
			advise.Apply(resolveKB(t), res.Document.Findings, advise.Options{Profile: "nist", AsOf: fixesAsOf})
			var got bytes.Buffer
			if err := finding.Encode(&got, res.Document); err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join(dir, "expected.json")
			if *charUpdate {
				if err := os.WriteFile(golden, got.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("no golden %s: run with -update-char once on unchanged code", golden)
			}
			if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got.Bytes()) {
				t.Errorf("%s: output changed; if deliberate run -update-char and review the diff\n--- got ---\n%s", name, got.String())
			}
		})
	}
}
