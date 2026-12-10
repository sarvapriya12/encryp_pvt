package core_test

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"

	"encrypinv/data"
	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/export"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/scan"
)

var exportUpdate = flag.Bool("update-golden", false, "rewrite the golden export files")

var exportAsOf = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

// exportSample covers the shapes the exporters treat differently: an
// algorithm with a mode, a key size and padding, a protocol, a dependency, an
// unknown and a suppressed finding.
func exportSample(t *testing.T) (*knowledge.KB, finding.Document) {
	t.Helper()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	engine := scan.NewEngine(scan.NewIndex(kb), scan.MatchOptions{})
	files := []struct{ path, lang, body string }{
		{"app/a b.js", "javascript", "const crypto = require('crypto');\ncrypto.createHash('md5');\ncrypto.createCipheriv('aes-256-gcm', k, iv);\ncrypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\ncrypto.createHash(pick());\n"},
		{"nginx.conf", "config", "ssl_protocols TLSv1 TLSv1.3;\n"},
		{"requirements.txt", "manifest", "pycrypto\n"},
	}
	doc := finding.Document{Schema: "encryp-inv/findings/v0"}
	for _, f := range files {
		obs, err := scan.DefaultReaders().Read(context.Background(), observe.File{Path: f.path, Lang: f.lang, Content: []byte(f.body)})
		if err != nil {
			t.Fatal(err)
		}
		doc.Findings = append(doc.Findings, engine.MatchFile(obs, "normal")...)
	}
	if len(doc.Findings) < 6 {
		t.Fatalf("the sample gave only %d findings: %+v", len(doc.Findings), doc.Findings)
	}
	doc.Findings[0].Suppressed = &finding.Suppression{Kind: "inline", Reason: "cache key only"}
	doc.Findings[0].Fingerprint = "fp0-sample"
	advise.Apply(kb, doc.Findings, advise.Options{Profile: "nist", AsOf: exportAsOf})
	return kb, doc
}

func TestExportGoldenAndSchema(t *testing.T) {
	t.Parallel()
	kb, doc := exportSample(t)
	cases := []struct {
		name    string
		schemas []string
		root    string
		write   func(*bytes.Buffer) error
	}{
		{"sample.sarif", []string{"sarif/sarif-schema-2.1.0.json"}, "sarif-schema-2.1.0.json",
			func(b *bytes.Buffer) error { _, err := export.SARIF(b, doc, "test"); return err }},
		{"sample.cdx.json", []string{"cyclonedx/bom-1.7.schema.json", "cyclonedx/spdx.schema.json", "cyclonedx/jsf-0.82.schema.json"}, "bom-1.7.schema.json",
			func(b *bytes.Buffer) error { return export.CBOM(b, kb, doc, "test") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var out, again bytes.Buffer
			if err := c.write(&out); err != nil {
				t.Fatal(err)
			}
			if err := c.write(&again); err != nil || !bytes.Equal(out.Bytes(), again.Bytes()) {
				t.Fatalf("output differs between runs (%v)", err)
			}
			exportLoadSchema(t, c.schemas...).check(t, c.root, out.Bytes())
			golden := filepath.Join("testdata", "export", c.name)
			if *exportUpdate {
				if err := os.WriteFile(golden, out.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")); !bytes.Equal(got, out.Bytes()) {
				t.Errorf("%s differs; run: go test ./tests/core -run ExportGolden -update-golden", golden)
			}
		})
	}
}

// The validator itself must reject a wrong document.
func TestExportSchemaValidatorRejects(t *testing.T) {
	t.Parallel()
	s := exportLoadSchema(t, "sarif/sarif-schema-2.1.0.json")
	var bad any
	if err := json.Unmarshal([]byte(`{"version":"9","runs":[{"tool":{"driver":{}}}]}`), &bad); err != nil {
		t.Fatal(err)
	}
	if errs := s.validate("sarif-schema-2.1.0.json", s.files["sarif-schema-2.1.0.json"], bad, ""); len(errs) < 2 {
		t.Fatalf("expected the version and the missing driver name to fail, got %v", errs)
	}
}

// The corpus exercises far more shapes than the sample.
func TestExportCorpusValidates(t *testing.T) {
	t.Parallel()
	scoreRealCorpus(t) // skips when the corpus is not there
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), scoreCorpusDir(), kb, scan.DefaultReaders(), scan.Options{})
	if err != nil {
		t.Fatal(err)
	}
	advise.Apply(kb, res.Document.Findings, advise.Options{Profile: "nist", AsOf: exportAsOf, IncludeUnverified: true})
	var sarif, cbom bytes.Buffer
	if _, err := export.SARIF(&sarif, res.Document, ""); err != nil {
		t.Fatal(err)
	}
	if err := export.CBOM(&cbom, kb, res.Document, ""); err != nil {
		t.Fatal(err)
	}
	exportLoadSchema(t, "sarif/sarif-schema-2.1.0.json").check(t, "sarif-schema-2.1.0.json", sarif.Bytes())
	exportLoadSchema(t, "cyclonedx/bom-1.7.schema.json", "cyclonedx/spdx.schema.json", "cyclonedx/jsf-0.82.schema.json").check(t, "bom-1.7.schema.json", cbom.Bytes())
}
