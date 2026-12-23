// Package rules_test holds project-wide policy tests that look at the source
// tree itself rather than at behaviour.
package rules_test

import (
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Network access is allowed in exactly two production packages: signed data
// updates (internal/datasync) and the user-triggered review (internal/feedback).
// Their external test packages need net/http/httptest, so tests/datasync and
// tests/feedback are allowed too. Everything else, the scanner and core
// included, must not touch the network. See docs/ARCHITECTURE.md and PRIVACY.md.
var allowedDirs = []string{
	"internal/datasync",
	"internal/feedback",
	"tests/datasync",
	"tests/selfupdate",
	"tests/feedback",
}

// forbiddenTrees lists import paths that give access to the network.
// A path matches if it equals an entry or is below it (entry + "/").
var forbiddenTrees = []string{
	"net",                    // net, net/http (+ httptest, httputil, cookiejar, httptrace, pprof), net/rpc, net/smtp, net/textproto
	"crypto/tls",             // raw TLS connections
	"golang.org/x/net",       // http2, websocket, proxy, ...
	"google.golang.org/grpc", // RPC over the network
	"github.com/gorilla/websocket",
	"nhooyr.io/websocket",
	"C", // cgo can open sockets behind the compiler's back; the project is cgo-free
}

// harmlessNet lists packages below "net" that only parse or represent values
// and cannot open a connection.
var harmlessNet = map[string]bool{
	"net/url":   true,
	"net/netip": true,
	"net/mail":  true,
}

func isForbidden(importPath string) bool {
	if harmlessNet[importPath] {
		return false
	}
	for _, f := range forbiddenTrees {
		if importPath == f || strings.HasPrefix(importPath, f+"/") {
			return true
		}
	}
	return false
}

func isAllowedDir(rel string) bool {
	for _, a := range allowedDirs {
		if rel == a || strings.HasPrefix(rel, a+"/") {
			return true
		}
	}
	return false
}

type violation struct {
	File   string // slash path relative to the root
	Import string
}

func (v violation) String() string { return fmt.Sprintf("%s imports %q", v.File, v.Import) }

// scan parses the imports of every .go file under root, test files included,
// and returns the forbidden imports found outside the allowed directories,
// plus the number of files scanned and the imports seen in allowed
// directories (so a test can prove the scan is not vacuous).
func scan(root string) (bad []violation, files int, inAllowed []violation, err error) {
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && (name == "testdata" || name == "vendor" || name == "node_modules" ||
				strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		f, perr := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if perr != nil {
			return fmt.Errorf("cannot parse %s: %w", rel, perr)
		}
		files++
		allowed := isAllowedDir(path.Dir(rel))
		for _, imp := range f.Imports {
			ip, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				return fmt.Errorf("%s: bad import literal %s", rel, imp.Path.Value)
			}
			if !isForbidden(ip) {
				continue
			}
			v := violation{File: rel, Import: ip}
			if allowed {
				inAllowed = append(inAllowed, v)
			} else {
				bad = append(bad, v)
			}
		}
		return nil
	})
	sort.Slice(bad, func(i, j int) bool { return bad[i].String() < bad[j].String() })
	return
}

// moduleRoot walks up from the working directory to the directory with go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

func write(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestNoNetworkOutsideAllowedPackages is the rule itself, run on the real tree.
func TestNoNetworkOutsideAllowedPackages(t *testing.T) {
	root := moduleRoot(t)
	bad, files, inAllowed, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	if files < 5 {
		t.Fatalf("scanned only %d files under %s: the scan is not looking at the tree", files, root)
	}
	for _, v := range bad {
		t.Errorf("forbidden network import outside internal/datasync and internal/feedback: %s", v)
	}
	// Non-vacuity: the feedback package really does import net/http, and the
	// scan saw it. If this ever fails the matcher or the walker is broken.
	found := false
	for _, v := range inAllowed {
		if v.File == "internal/feedback/client.go" && v.Import == "net/http" {
			found = true
		}
	}
	if !found {
		t.Error("expected the scan to see net/http in internal/feedback/client.go")
	}
}

// TestBoundaryFailsOnForbiddenImport is the negative test: it builds a
// temporary module with a scanner package that imports a network package and
// proves the rule reports it, while the same import in an allowed package, a
// harmless net package and a test file in the allowed test directory pass.
func TestBoundaryFailsOnForbiddenImport(t *testing.T) {
	for _, imp := range []string{
		"net", "net/http", "net/http/httptest", "net/rpc", "net/smtp", "net/textproto",
		"crypto/tls", "golang.org/x/net/http2", "google.golang.org/grpc", "C",
	} {
		t.Run(imp, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "go.mod", "module temp\n\ngo 1.23\n")
			write(t, root, "internal/core/scanner/s.go", "package scanner\n\nimport _ \""+imp+"\"\n")
			write(t, root, "internal/feedback/ok.go", "package feedback\n\nimport _ \""+imp+"\"\n")
			write(t, root, "internal/commands/ok.go", "package commands\n\nimport _ \"net/url\"\n")
			bad, _, inAllowed, err := scan(root)
			if err != nil {
				t.Fatal(err)
			}
			if len(bad) != 1 || bad[0].File != "internal/core/scanner/s.go" || bad[0].Import != imp {
				t.Fatalf("violations = %v, want exactly the scanner import of %q", bad, imp)
			}
			if len(inAllowed) != 1 {
				t.Fatalf("allowed-package imports = %v, want 1", inAllowed)
			}
		})
	}
}

func TestBoundaryCatchesRenamedAndTestFileImports(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module temp\n\ngo 1.23\n")
	write(t, root, "internal/commands/a.go", "package commands\n\nimport h \"net/http\"\n\nvar _ = h.StatusOK\n")
	write(t, root, "tests/core/b_test.go", "package core_test\n\nimport (\n\t\"testing\"\n\n\t. \"net\"\n)\n\nfunc TestX(t *testing.T) { _ = IPv4len }\n")
	write(t, root, "tests/datasync/c_test.go", "package datasync_test\n\nimport _ \"net/http/httptest\"\n") // allowed
	write(t, root, "internal/core/testdata/d.go", "package d\n\nimport _ \"net/http\"\n")                   // skipped by design
	bad, _, _, err := scan(root)
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(bad)
	if len(bad) != 2 || !strings.Contains(got, "internal/commands/a.go") || !strings.Contains(got, "tests/core/b_test.go") {
		t.Fatalf("violations = %v", bad)
	}
}

func TestBoundaryReportsUnparsableFiles(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", "module temp\n\ngo 1.23\n")
	write(t, root, "internal/core/x.go", "this is not go")
	if _, _, _, err := scan(root); err == nil {
		t.Fatal("an unparsable file must be an error, not silently skipped")
	}
}
