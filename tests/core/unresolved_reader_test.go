package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/c"
	"encrypinv/internal/core/readers/cpp"
	"encrypinv/internal/core/readers/js"
	"encrypinv/internal/core/readers/ts"
)

func TestTypedPrototypesAreNotCalls(t *testing.T) {
	for _, tc := range []struct {
		lang string
		rd   observe.Reader
	}{
		{"c", c.Reader{}}, {"cpp", cpp.Reader{}},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			src := []byte("int EVP_DigestInit_ex(EVP_MD_CTX*, const EVP_MD*, ENGINE*);\nint opt_cipher(const char *name, char **value);\nint one_arg(int);\nvoid f(void) { EVP_DigestInit_ex(ctx, md, engine); other(); EVP_sha3_256(); }\n")
			obs, err := observe.Checked(tc.rd).Read(context.Background(), observe.File{Path: "x.h", Lang: tc.lang, Content: src})
			if err != nil {
				t.Fatal(err)
			}
			calls, later := 0, 0
			for _, o := range obs {
				if o.Kind != observe.KindCall {
					continue
				}
				if o.Line <= 3 {
					t.Errorf("prototype emitted as call: %+v", o)
				}
				if o.Line == 4 && o.Symbol == "EVP_DigestInit_ex" {
					calls++
				}
				if o.Line == 4 && o.Symbol == "EVP_sha3_256" {
					later++
				}
			}
			if calls != 1 || later != 1 {
				t.Fatalf("real calls = %d, %d; observations: %+v", calls, later, obs)
			}
		})
	}
}

func TestObjectVariablePropertiesReachCall(t *testing.T) {
	for _, tc := range []struct {
		lang string
		rd   observe.Reader
	}{
		{"javascript", js.Reader{}}, {"typescript", ts.Reader{}},
	} {
		t.Run(tc.lang, func(t *testing.T) {
			src := []byte("const algorithm = { name: 'HMAC', hash: 'SHA-256' }; crypto.subtle.sign(algorithm, key, data); algorithm.name = dynamic; crypto.subtle.sign(algorithm, key, data); crypto.subtle.importKey('raw', k, {name:'AES-GCM', length:256}, true, []);")
			obs, err := observe.Checked(tc.rd).Read(context.Background(), observe.File{Path: "x.js", Lang: tc.lang, Content: src})
			if err != nil {
				t.Fatal(err)
			}
			signs := 0
			inline := false
			for _, o := range obs {
				if o.Kind != observe.KindCall {
					continue
				}
				if o.Symbol == "crypto.subtle.sign" {
					signs++
					hasName := false
					for _, a := range o.Args {
						hasName = hasName || a.Name == "name" && a.Value == "HMAC"
					}
					if hasName != (signs == 1) {
						t.Errorf("sign %d named args: %+v", signs, o.Args)
					}
				}
				if o.Symbol == "crypto.subtle.importKey" {
					for _, a := range o.Args {
						inline = inline || a.Name == "name" && a.Value == "AES-GCM"
					}
				}
			}
			if signs != 2 || !inline {
				t.Fatalf("signs=%d inline=%v; observations: %+v", signs, inline, obs)
			}
		})
	}
}

func TestObjectVariableDoesNotCrossFunction(t *testing.T) {
	src := []byte("function a() { const algorithm = { name: 'HMAC' }; } function b() { crypto.subtle.sign(algorithm, key, data); }")
	obs, err := observe.Checked(ts.Reader{}).Read(context.Background(), observe.File{Path: "x.ts", Lang: "typescript", Content: src})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range obs {
		if o.Kind == observe.KindCall && o.Symbol == "crypto.subtle.sign" {
			for _, a := range o.Args {
				if a.Name == "name" {
					t.Fatalf("cross-function object used: %+v", o.Args)
				}
			}
			return
		}
	}
	t.Fatal("sign call missing")
}
