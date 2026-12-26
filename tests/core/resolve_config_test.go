package core_test

import (
	"reflect"
	"testing"

	"encrypinv/internal/core/resolve"
	"encrypinv/internal/core/scan"
)

func TestResolveConfigLookupPython(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("config_py"), scan.Options{})

	f := resolveOne(t, res, "app/main.py", 6)
	resolveWant(t, f, "resolved", "MD5", `reads environment "HASH_ALGO"`, `.env:1`, "the deployed value may differ")
	if f.Confidence != "low" {
		t.Errorf("confidence %q, want low (a config value is a hint, not what runs)", f.Confidence)
	}
	// a repository value and a code default disagree: both are candidates
	g := resolveOne(t, res, "app/main.py", 10)
	if g.Status != "ambiguous" || !reflect.DeepEqual(resolveCandidates(g), []string{"MD5", "SHA-256"}) {
		t.Errorf("status %q candidates %v, want ambiguous [MD5 SHA-256]: %+v", g.Status, resolveCandidates(g), g)
	}
	// no value anywhere: unknown, and it says what was searched
	u := resolveOne(t, res, "app/main.py", 14)
	resolveWant(t, u, "unknown", "", "the repository's config files declare none")
	// a name assigned once from a read is followed
	resolveWant(t, resolveOne(t, res, "app/main.py", 19), "resolved", "MD5", "line 18")
	// only the code default
	resolveWant(t, resolveOne(t, res, "app/main.py", 23), "resolved", "SHA-1", "default written in the code")
}

func TestResolveConfigLookupJavaProperties(t *testing.T) {
	t.Parallel()
	res := resolveScan(t, resolveFixture("config_java"), scan.Options{})
	resolveWant(t, resolveOne(t, res, "src/Conf.java", 5), "resolved", "MD5", `reads property "digest.algorithm"`, "app.properties:2")
}

func TestResolveConfigReassignedNameIsNotFollowed(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		".env": "K=md5\n",
		"m.py": "import hashlib\nimport os\n\n\ndef f(flag):\n    n = os.environ.get(\"K\")\n    if flag:\n        n = \"sha1\"\n    return hashlib.new(n)\n",
	})
	res := resolveScan(t, dir, scan.Options{})
	f := resolveOne(t, res, "m.py", 9)
	if f.Status == "resolved" {
		t.Errorf("a name assigned twice was followed to one value: %+v", f)
	}
}

func TestResolveConfigIndexFormats(t *testing.T) {
	t.Parallel()
	files := []resolve.ConfigFile{
		{Path: "a/app.properties", Content: []byte("# c\n! c2\nhash.algo = SHA-1\nother: x\nlong=a\\\n  b\nbad line without separator\nesc=a\\u0041\n")},
		{Path: ".env", Content: []byte("\xef\xbb\xbfexport HASH=md5\nQUOTED=\"sha256\"\nSINGLE='x y'\nINLINE=v # note\n1BAD=x\n")},
		{Path: "conf/app.yml", Content: []byte("app:\n  hash:\n    algo: sha1\n  list:\n    - a\n  anchor: &x v\n  tag: !!str v\nplain: 'q'\n")},
		{Path: "bin.env", Content: []byte("A=b\x00c\n")},
		{Path: "notes.txt", Content: []byte("x=y\n")},
	}
	ix := resolve.NewConfigIndex(files)
	if ix.Files() != 3 {
		t.Errorf("Files() = %d, want 3 (binary and other formats are not read)", ix.Files())
	}
	want := map[string]string{
		"hash.algo": "SHA-1", "other": "x", "long": "ab", "esc": "aA",
		"HASH": "md5", "QUOTED": "sha256", "SINGLE": "x y", "INLINE": "v",
		"app.hash.algo": "sha1", "plain": "q",
	}
	got := map[string]string{}
	for _, e := range ix.Entries() {
		got[e.Key] = e.Value
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("key %q = %q, want %q (entries: %v)", k, got[k], v, got)
		}
	}
	for _, k := range []string{"anchor", "app.anchor", "tag", "app.tag", "1BAD", "app.list"} {
		if v, ok := got[k]; ok {
			t.Errorf("key %q = %q must be skipped, not read", k, v)
		}
	}
	if ix.Skipped() == 0 {
		t.Errorf("Skipped() = 0, want the unreadable lines counted")
	}
}

func TestResolveConfigLookupMatchesWholeSegments(t *testing.T) {
	t.Parallel()
	ix := resolve.NewConfigIndex([]resolve.ConfigFile{
		{Path: "c.yml", Content: []byte("app:\n  hash:\n    algo: sha1\n    algorithm: md5\n")},
	})
	got := ix.Lookup("hash.algo")
	if len(got) != 1 || got[0].Value != "sha1" || got[0].File != "c.yml" || got[0].Line != 3 {
		t.Errorf("Lookup(hash.algo) = %+v, want only the entry at c.yml:3", got)
	}
	if got := ix.Lookup("algo"); len(got) != 1 {
		t.Errorf("Lookup(algo) = %+v, want 1 (not algorithm)", got)
	}
	if got := ix.Lookup(""); got != nil {
		t.Errorf("Lookup(\"\") = %+v, want nil", got)
	}
}

func FuzzResolveConfigIndex(f *testing.F) {
	for _, s := range []string{"", "a=b\n", "a: b\n  c: d\n", "\xef\xbb\xbfK=\"v\n", "a:\n\t- b\n", "x=\\", "k: &a v\n", "# only\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, p := range []string{"x.properties", ".env", "x.yml"} {
			ix := resolve.NewConfigIndex([]resolve.ConfigFile{{Path: p, Content: []byte(s)}})
			for _, e := range ix.Entries() {
				if e.Key == "" || e.Line < 1 {
					t.Fatalf("bad entry %+v from %q", e, s)
				}
			}
			ix.Lookup("a.b")
		}
	})
}
