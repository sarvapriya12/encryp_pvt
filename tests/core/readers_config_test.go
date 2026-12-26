package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/config"
	"testing"
)

func TestCfgreaderCorpus(t *testing.T) {
	creaderCorpus(t, "config", "config", config.Reader{}.WithData(testReaderData(t)))
}

func TestCfgreaderIdiom(t *testing.T) {
	cases := []struct {
		path, src string
		keys      []string
	}{
		{"site.conf", "server {\n listen 443;\n ssl_protocols TLSv1 TLSv1.2;\n}\n# ssl_protocols SSLv3;\n", []string{"listen", "ssl_protocols"}},
		{"sshd_config", "Ciphers aes128-cbc,3des-cbc\nMACs hmac-md5,hmac-sha2-256\nKexAlgorithms diffie-hellman-group1-sha1,curve25519-sha256\n", []string{"Ciphers", "MACs", "KexAlgorithms"}},
		{"app.properties", "server.ssl.protocol=TLSv1\n", []string{"server.ssl.protocol"}},
		{"settings.yaml", "tls:\n  min_version: \"1.0\"\n  verify_certificates: false\n", []string{"tls.min_version", "tls.verify_certificates"}},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			o, e := observe.Checked(config.Reader{}.WithData(testReaderData(t))).Read(context.Background(), observe.File{Path: tc.path, Lang: "config", Content: []byte(tc.src)})
			if e != nil {
				t.Fatal(e)
			}
			for _, k := range tc.keys {
				creaderExact(t, o, observe.KindConfigKey, k, 1)
			}
			for _, x := range o {
				if x.Kind != observe.KindConfigKey && x.Kind != observe.KindCall {
					t.Fatalf("wrong kind: %+v", x)
				}
				if x.Kind == observe.KindCall && x.Symbol == "Ciphers" && len(x.Args) != 2 {
					t.Fatalf("list args: %+v", x)
				}
			}
		})
	}
}
