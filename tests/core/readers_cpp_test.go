package core_test

import (
	"context"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/cpp"
	"testing"
)

func TestCppreaderCorpus(t *testing.T) { creaderCorpus(t, "cpp", "cpp", cpp.Reader{}) }

func TestCppreaderIdiom(t *testing.T) {
	src := []byte("#include <x.hpp>\n#define N 42\nvoid f(){ CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption e; std::mt19937 gen(N); Botan::HashFunction::create(\"MD5\"); }\n")
	o, e := observe.Checked(cpp.Reader{}).Read(context.Background(), observe.File{Path: "a.cpp", Lang: "cpp", Content: src})
	if e != nil {
		t.Fatal(e)
	}
	creaderExact(t, o, observe.KindImport, "x.hpp", 1)
	creaderExact(t, o, observe.KindConstant, "N", 1)
	creaderExact(t, o, observe.KindCall, "CryptoPP::ECB_Mode<CryptoPP::AES>::Encryption", 1)
	creaderExact(t, o, observe.KindCall, "std::mt19937", 1)
	creaderExact(t, o, observe.KindCall, "Botan::HashFunction::create", 1)
	for _, x := range o {
		if x.Kind == observe.KindLiteral {
			t.Fatalf("noise: %+v", x)
		}
	}
}
