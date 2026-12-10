package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/manifest"
	"testing"
)

func TestMfreaderCorpus(t *testing.T) { creaderCorpus(t, "manifests", "manifest", manifest.Reader{}) }

func TestMfreaderIdiom(t *testing.T) {
	cases := []struct{ file, src, symbol, version string }{
		{"go.mod", "module x\nrequire example.org/lib v1.2.3\n", "example.org/lib", "v1.2.3"},
		{"pom.xml", "<project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>1.2</version></dependency></dependencies></project>", "a:b", "1.2"},
		{"requirements.txt", "pkg==1.2\n", "pkg", "1.2"},
		{"package.json", "{\"dependencies\":{\"pkg\":\"^1.2\"}}", "pkg", "^1.2"},
		{"Cargo.toml", "[dependencies]\npkg = \"1.2\"\n", "pkg", "1.2"},
		{"App.csproj", "<PackageReference Include=\"Pkg\" Version=\"1.2\" />", "Pkg", "1.2"},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			o, e := observe.Checked(manifest.Reader{}).Read(context.Background(), observe.File{Path: tc.file, Lang: "manifest", Content: []byte(tc.src)})
			if e != nil {
				t.Fatal(e)
			}
			if len(o) != 1 || o[0].Kind != observe.KindDependency || o[0].Symbol != tc.symbol || o[0].Value != tc.version {
				t.Fatalf("got %+v", o)
			}
		})
	}
}
