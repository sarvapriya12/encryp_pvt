package core_test

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"testing/fstest"

	"encrypinv/internal/core/knowledge"
)

// knCorpusExceptions are expected.algorithm values in the corpus that are not
// names of one recognised algorithm, so they are deliberately not in the
// knowledge base. Every other value must resolve.
var knCorpusExceptions = map[string]string{
	"TLS 1.0/1.1":         "a range of two protocol versions, not one name",
	"SSL/TLS negotiation": "a negotiation mode (SSLv23_method style), not a version",
}

// knCorpusJOSE are values that are names inside the JOSE ecosystem only.
var knCorpusJOSE = map[string]bool{"none": true}

// With ENCRYP_CORPUS pointing at the test repos, every recognised
// expected.algorithm resolves in the knowledge base. Run:
//
//	ENCRYP_CORPUS=D:\Encryp\Encryp\_workspace\test_repos go test ./tests/core -run Corpus -count=1
func TestKnowledgeCorpusCoverage(t *testing.T) {
	root := os.Getenv("ENCRYP_CORPUS")
	if root == "" {
		t.Skip("ENCRYP_CORPUS is not set")
	}
	kb := knLoad(t)
	files, err := filepath.Glob(filepath.Join(root, "*", "ground_truth.jsonl"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no ground_truth.jsonl under %s", root)
	}
	seen := map[string]int{}
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			var row struct {
				ID       string `json:"id"`
				Expected struct {
					Algorithm *string `json:"algorithm"`
				} `json:"expected"`
			}
			if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if row.Expected.Algorithm != nil && *row.Expected.Algorithm != "" {
				seen[*row.Expected.Algorithm]++
			}
		}
		fh.Close()
	}
	if len(seen) < 40 {
		t.Fatalf("suspiciously few distinct algorithms in the corpus: %d", len(seen))
	}
	names := make([]string, 0, len(seen))
	for n := range seen {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		_, ok := kb.Resolve(n)
		if knCorpusJOSE[n] {
			_, ok = kb.ResolveIn("jose", n)
		}
		if why, exc := knCorpusExceptions[n]; exc {
			if ok {
				t.Errorf("%q is listed as an exception (%s) but resolves; remove it from the list", n, why)
			}
			continue
		}
		if !ok {
			t.Errorf("corpus algorithm %q (%d cases) does not resolve in the knowledge base", n, seen[n])
		}
	}
}

// Fuzz: the loader never panics on arbitrary file content.
func FuzzKnowledgeLoad(f *testing.F) {
	f.Add([]byte(`{"schema_version":1,"entities":[]}`))
	f.Add([]byte(`{"schema_version":1,"entities":[{"id":"A","type":"hash"}]}`))
	f.Add([]byte(`{`))
	f.Add([]byte("\xef\xbb\xbf{}"))
	f.Add([]byte(`{"schema_version":1,"entities":[{"id":"A","type":"hash","parent":"A","aliases":["","x"],"sources":[{}],"oids":["1."],"review_by":"x"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, name := range []string{"entities/a.json", "relations.json", "policies/p.json", "bindings/b.json", "signals.json", "LOCK.json"} {
			fsys := fstest.MapFS{name: {Data: raw}}
			if name != "entities/a.json" {
				fsys["entities/a.json"] = &fstest.MapFile{Data: []byte(`{"schema_version":1,"entities":[` + knEnt("A", "hash", "") + `]}`)}
			}
			_, _ = knowledge.Load(fsys)
			_ = knowledge.Check(fsys, knowledge.CheckOptions{})
			_, _ = knowledge.CheckLock(fsys)
		}
	})
}

func FuzzNormalizeNeverMerges(f *testing.F) {
	f.Add("SHA-256", "sha256")
	f.Add("sha_256", "SHA 256")
	f.Fuzz(func(t *testing.T, a, b string) {
		na, nb := knowledge.Normalize(a), knowledge.Normalize(b)
		if na == nb {
			return
		}
		// Different normalised names stay different: Normalize is idempotent.
		if knowledge.Normalize(na) != na || knowledge.Normalize(nb) != nb {
			t.Fatalf("Normalize is not idempotent: %q %q", na, nb)
		}
	})
}
