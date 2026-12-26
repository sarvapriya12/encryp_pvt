package core_test

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
)

// The family fixtures use each algorithm through a real library API. A line
// carries "want: X" (the scan must report X there) or "gap: X" (it does not
// yet); a comment-only line applies to the line below it. A gap that starts to
// be found fails the test, so the list of gaps cannot go stale.
type familyCase struct {
	family, file string
	line         int
	want         string
	gap          bool
}

func familyCases(t *testing.T, root string) []familyCase {
	t.Helper()
	var out []familyCase
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		fh, err := os.Open(path)
		if err != nil {
			return err
		}
		defer fh.Close()
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		family, _, _ := strings.Cut(rel, "/")
		sc := bufio.NewScanner(fh)
		for n := 1; sc.Scan(); n++ {
			text := strings.TrimSpace(sc.Text())
			for _, mark := range []string{"want: ", "gap: "} {
				i := strings.Index(text, "# "+mark)
				if i < 0 {
					i = strings.Index(text, "// "+mark)
				}
				if i < 0 {
					continue
				}
				line := n
				if i == 0 {
					line++
				}
				want := strings.TrimSpace(text[i+strings.Index(text[i:], mark)+len(mark):])
				out = append(out, familyCase{family, rel, line, want, mark == "gap: "})
			}
		}
		return sc.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// familyNames are the ways one finding can name what it found.
func familyNames(f finding.Finding) []string {
	names := []string{f.Algorithm, f.Mode, f.Padding}
	if f.Mode != "" {
		names = append(names, f.Algorithm+"-"+f.Mode)
	}
	if f.KeyBits > 0 {
		names = append(names, f.Algorithm+"-"+strconv.Itoa(f.KeyBits))
	}
	if f.Hash != "" {
		names = append(names, f.Algorithm+"-"+f.Hash, f.Algorithm+"-HMAC-"+f.Hash)
	}
	return names
}

func TestFamiliesAreFound(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("testdata", "families")
	res, err := scan.Run(context.Background(), root, kb, scan.DefaultReaders(), scan.Options{NoSignals: true})
	if err != nil {
		t.Fatal(err)
	}
	at := map[string][]finding.Finding{}
	for _, f := range res.Document.Findings {
		if strings.HasPrefix(f.File, "00-negatives/") {
			t.Errorf("lookalike reported: %s:%d %s %s (%s)", f.File, f.Line, f.Status, f.Algorithm, f.Rule)
		}
		at[f.File+"\x00"+strconv.Itoa(f.Line)] = append(at[f.File+"\x00"+strconv.Itoa(f.Line)], f)
	}
	total, found := map[string]int{}, map[string]int{}
	var families []string
	for _, c := range familyCases(t, root) {
		if _, ok := kb.Entity(c.want); !ok {
			t.Fatalf("%s:%d: %q is not an entity of the knowledge base", c.file, c.line, c.want)
		}
		if total[c.family] == 0 {
			families = append(families, c.family)
		}
		total[c.family]++
		hit := false
		var saw []string
		for _, f := range at[c.file+"\x00"+strconv.Itoa(c.line)] {
			saw = append(saw, f.Status+" "+f.Algorithm+" "+f.Mode+" "+f.Padding)
			if f.Status != finding.StatusResolved {
				continue
			}
			for _, n := range familyNames(f) {
				if e, ok := kb.Resolve(n); n == c.want || (ok && e.ID == c.want) {
					hit = true
				}
			}
		}
		switch {
		case hit:
			found[c.family]++
			if c.gap {
				t.Errorf("%s:%d: %s is found now; change \"gap:\" to \"want:\"", c.file, c.line, c.want)
			}
		case !c.gap:
			t.Errorf("%s:%d: %s not found (saw %q)", c.file, c.line, c.want, saw)
		}
	}
	slices.Sort(families)
	all, ok := 0, 0
	for _, f := range families {
		t.Logf("%-18s %3d of %3d found", f, found[f], total[f])
		all, ok = all+total[f], ok+found[f]
	}
	t.Logf("%-18s %3d of %3d found", "total", ok, all)
}
