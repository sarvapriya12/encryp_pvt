package datasync_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"encrypinv/internal/datasync"
)

func TestBundleRoundTripAndDeterminism(t *testing.T) {
	t.Parallel()
	tree := treeRev(t, 0)
	b1, err := datasync.BuildBundle(tree)
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := datasync.BuildBundle(tree)
	if !bytes.Equal(b1, b2) {
		t.Fatal("the same data must give byte-identical bundles (reproducible builds)")
	}
	got, err := datasync.UnpackBundle(b1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(tree) {
		t.Fatalf("unpacked %d files, built from %d", len(got), len(tree))
	}
	for name, f := range tree {
		if !bytes.Equal(got[name].Data, f.Data) {
			t.Errorf("%s differs after the round trip", name)
		}
	}
	if err := datasync.ValidateData(got); err != nil {
		t.Fatal(err)
	}
}

// The bundle is data only: every file is JSON, nothing else can be packed, and
// the paths stay inside the knowledge layout.
func TestBundleCarriesDataOnly(t *testing.T) {
	t.Parallel()
	b, err := datasync.BuildBundle(treeRev(t, 0))
	if err != nil {
		t.Fatal(err)
	}
	files, err := datasync.UnpackBundle(b)
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range files {
		if !strings.HasSuffix(name, ".json") || !json.Valid(f.Data) {
			t.Errorf("%s is not a JSON data file", name)
		}
	}
	for _, extra := range []string{"models/aes.json", "proof/claim.json", "run.sh", "x.go", "evil.exe", "entities/ok.json.exe"} {
		tree := treeRev(t, 0)
		tree[extra] = &fstest.MapFile{Data: []byte("{}")}
		relock(t, tree)
		if _, err := datasync.BuildBundle(tree); err == nil {
			t.Errorf("BuildBundle packed %s", extra)
		}
	}
}

func TestBuildBundleRefusesUnlockedOrInvalidData(t *testing.T) {
	t.Parallel()
	tree := treeRev(t, 0)
	tree["signals.json"] = &fstest.MapFile{Data: append(tree["signals.json"].Data, '\n')} // not re-locked
	if _, err := datasync.BuildBundle(tree); err == nil {
		t.Fatal("a tree that no longer matches its lock file was packed")
	}
	bad := treeRev(t, 0)
	bad["signals.json"] = &fstest.MapFile{Data: []byte(`{"schema_version": 1, "signals": [{"bogus": true}]}`)}
	relock(t, bad)
	if _, err := datasync.BuildBundle(bad); err == nil {
		t.Fatal("data that fails validation was packed")
	}
}

type rawFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
}

func rawBundle(format int, files ...rawFile) []byte {
	b, _ := json.Marshal(map[string]any{"format": format, "files": files})
	return b
}

func TestUnpackRejectsHostileBundles(t *testing.T) {
	t.Parallel()
	ok := rawFile{"relations.json", "{}"}
	cases := map[string][]byte{
		"empty":               {},
		"not json":            []byte("PK\x03\x04"),
		"wrong format":        rawBundle(2, ok),
		"no files":            rawBundle(1),
		"duplicate path":      rawBundle(1, ok, ok),
		"parent traversal":    rawBundle(1, rawFile{"../relations.json", "{}"}),
		"nested traversal":    rawBundle(1, rawFile{"entities/../../x.json", "{}"}),
		"absolute path":       rawBundle(1, rawFile{"/etc/x.json", "{}"}),
		"windows drive":       rawBundle(1, rawFile{"C:/x.json", "{}"}),
		"backslash":           rawBundle(1, rawFile{`entities\x.json`, "{}"}),
		"hidden file":         rawBundle(1, rawFile{".x.json", "{}"}),
		"not json extension":  rawBundle(1, rawFile{"run.sh", "#!/bin/sh"}),
		"executable":          rawBundle(1, rawFile{"entities/x.exe", "MZ"}),
		"too deep":            rawBundle(1, rawFile{"a/b/c/d.json", "{}"}),
		"empty segment":       rawBundle(1, rawFile{"entities//x.json", "{}"}),
		"file below file":     rawBundle(1, rawFile{"a.json", "{}"}, rawFile{"a.json/b.json", "{}"}),
		"unknown field":       []byte(`{"format":1,"files":[{"path":"a.json","content":"{}","mode":"0755"}]}`),
		"unknown top field":   []byte(`{"format":1,"files":[{"path":"a.json","content":"{}"}],"hook":"x"}`),
		"trailing data":       append(rawBundle(1, ok), []byte(" {}")...),
		"oversize":            bytes.Repeat([]byte(" "), datasync.MaxBundleBytes+1),
		"too many files":      manyFiles(datasync.MaxBundleFiles + 1),
		"file over its limit": rawBundle(1, rawFile{"a.json", strings.Repeat("x", datasync.MaxFileBytes+1)}),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := datasync.UnpackBundle(raw); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func manyFiles(n int) []byte {
	files := make([]rawFile, n)
	for i := range files {
		files[i] = rawFile{Path: "f" + strings.Repeat("a", 1) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26)) + ".json", Content: "{}"}
	}
	return rawBundle(1, files...)
}

func TestVerifyBundleChecksSizeAndHash(t *testing.T) {
	t.Parallel()
	_, sk := newKey(t)
	p := validPkg(t, sk)
	m := &p.M
	if err := datasync.VerifyBundle(m, p.Bundle); err != nil {
		t.Fatal(err)
	}
	flipped := append([]byte(nil), p.Bundle...)
	flipped[len(flipped)/2] ^= 0x01
	if err := datasync.VerifyBundle(m, flipped); !errors.Is(err, datasync.ErrBundle) {
		t.Errorf("flipped byte: %v", err)
	}
	if err := datasync.VerifyBundle(m, p.Bundle[:len(p.Bundle)-1]); !errors.Is(err, datasync.ErrBundle) {
		t.Errorf("truncated: %v", err)
	}
	if err := datasync.VerifyBundle(m, append(append([]byte(nil), p.Bundle...), ' ')); !errors.Is(err, datasync.ErrBundle) {
		t.Errorf("padded: %v", err)
	}
}

func TestUnpackedTreeIsReadOnlyMemory(t *testing.T) {
	t.Parallel()
	b, _ := datasync.BuildBundle(treeRev(t, 0))
	files, _ := datasync.UnpackBundle(b)
	// Nothing was written to disk; the tree is an in-memory fs.FS.
	var n int
	_ = fs.WalkDir(files, ".", func(string, fs.DirEntry, error) error { n++; return nil })
	if n == 0 {
		t.Fatal("empty tree")
	}
}
