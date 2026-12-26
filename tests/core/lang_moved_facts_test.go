package core_test

import (
	"regexp"
	"strings"
	"testing"

	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/lang"
	"encrypinv/internal/core/walk"
)

func TestBindingLanguagesComeFromSourceRows(t *testing.T) {
	// Groovy is a source row but was absent from the old binding list.
	good := strings.Replace(knBinding, `"language":"java"`, `"language":"groovy"`, 1)
	if _, err := knowledge.Load(knBindFS(good)); err != nil {
		t.Fatalf("table language rejected: %v", err)
	}
	bad := strings.Replace(knBinding, `"language":"java"`, `"language":"definitely-unknown"`, 1)
	if _, err := knowledge.Load(knBindFS(bad)); err == nil {
		t.Fatal("unknown binding language accepted")
	}
}

func TestKeyFormatFactsInTable(t *testing.T) {
	for _, tc := range []struct {
		id, reader, binary string
		format, raw        bool
		magic              uint32
	}{
		{"pem", "pem", "sequence", false, false, 0},
		{"der", "pem", "sequence", false, false, 0},
		{"pkcs12", "pkcs12", "always", true, false, 0},
		{"jks", "jks", "always", true, false, 0xfeedfeed},
		{"jceks", "jceks", "always", true, false, 0xcececece},
		{"bks", "bks", "always", true, true, 0},
	} {
		got := lang.Get(tc.id)
		if lang.Reader(tc.id) != tc.reader || got.BinaryKey != tc.binary || got.KeyFormat != tc.format || got.RawKeystore != tc.raw || got.KeystoreMagic != tc.magic {
			t.Errorf("%s: wrong format facts: %+v", tc.id, got)
		}
		if tc.magic != 0 && lang.KeyMagic(tc.magic) != tc.id {
			t.Errorf("%s: magic lookup failed", tc.id)
		}
	}
	if lang.KeyMagic(0) != "" {
		t.Fatal("zero magic must not select a format")
	}
	for _, tc := range []struct{ id, reader string }{{"config", "config"}, {"manifest", "manifest"}} {
		if got := lang.Reader(tc.id); got != tc.reader {
			t.Errorf("%s reader = %s", tc.id, got)
		}
	}
}

func TestConfigReadFormsInTable(t *testing.T) {
	cases := []struct{ id, expr, kind string }{
		{"python", `os.environ["HASH"]`, "environment"},
		{"python", `os.getenv("HASH", "SHA-256")`, "environment"},
		{"java", `System.getProperty("hash", "SHA-256")`, "property"},
		{"java", `System.getenv("HASH")`, "environment"},
		{"go", `os.Getenv("HASH")`, "environment"},
		{"go", `viper.GetString("hash")`, "property"},
	}
	for _, tc := range cases {
		found := false
		for _, form := range lang.Get(tc.id).ConfigReads {
			if regexp.MustCompile(form.Pattern).MatchString(tc.expr) && form.Kind == tc.kind {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s form matches %q", tc.id, tc.kind, tc.expr)
		}
	}
	if len(lang.Get("rust").ConfigReads) != 0 {
		t.Fatal("unconfigured language has config forms")
	}
}

func TestDockerfileNamesComeFromTable(t *testing.T) {
	for _, name := range []string{"Dockerfile", "Dockerfile.fips", "service.dockerfile"} {
		id, ok := lang.ByFileName(strings.ToLower(name))
		if !ok || id != "dockerfile" {
			t.Errorf("%s: table lookup = %s, %v", name, id, ok)
		}
		id, kind, _ := walk.Classify(name, nil)
		if id != "dockerfile" || kind != walk.KindConfig {
			t.Errorf("%s: classify = %s/%s", name, id, kind)
		}
	}
	if _, ok := lang.ByFileName("mydockerfile"); ok {
		t.Fatal("near miss matched")
	}
}
