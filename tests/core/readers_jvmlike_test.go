package core_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/jvmlike"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestJVMLikeReaderImportsConstructorsAndStrings(t *testing.T) {
	t.Parallel()
	rd := observe.Checked(jvmlike.New())

	kt := `import javax.crypto.Cipher as JceCipher
import javax.crypto.spec.SecretKeySpec
import java.security.*

const val DEFAULT_ALG = "DES/ECB/PKCS5Padding"

fun run(keyBytes: ByteArray, mode: String) {
    val c = JceCipher.getInstance(DEFAULT_ALG)
    val d = JceCipher.getInstance("AES/$mode")
    val k = SecretKeySpec(keyBytes, "AES")
    val r = SecureRandom()
}
`
	obs, err := rd.Read(context.Background(), observe.File{Path: "App.kt", Lang: "kotlin", Content: []byte(kt)})
	if err != nil {
		t.Fatal(err)
	}
	calls := map[string]observe.Observation{}
	var imports []observe.Observation
	for _, o := range obs {
		switch o.Kind {
		case observe.KindImport:
			imports = append(imports, o)
		case observe.KindCall:
			calls[fmt.Sprintf("%s@%d", o.Symbol, o.Line)] = o
		}
	}
	if len(imports) != 3 {
		t.Fatalf("kotlin imports = %+v", imports)
	}
	if calls["javax.crypto.Cipher.getInstance@8"].Args[0].Resolved != "DES/ECB/PKCS5Padding" {
		t.Fatalf("const val not folded: %+v", calls["javax.crypto.Cipher.getInstance@8"])
	}
	if a := calls["javax.crypto.Cipher.getInstance@9"].Args[0]; a.Kind != observe.ArgExpression || a.Resolved != "" {
		t.Fatalf("kotlin $-string became a literal: %+v", a)
	}
	if _, ok := calls["javax.crypto.spec.SecretKeySpec@10"]; !ok {
		t.Fatalf("bare constructor SecretKeySpec missing: %+v", calls)
	}
	if _, ok := calls["SecureRandom@11"]; !ok {
		t.Fatalf("wildcard-imported bare constructor SecureRandom missing: %+v", calls)
	}

	sc := `import javax.crypto.{Cipher, Mac => JceMac}
import javax.crypto.spec.SecretKeySpec
import java.security._

object App {
  def run(keyBytes: Array[Byte], mode: String): Unit = {
    val c1 = Cipher.getInstance("DES/ECB/PKCS5Padding")
    val c2 = Cipher.getInstance(s"AES/$mode")
    val c3 = Cipher.getInstance(f"AES/CBC/$mode%s")
    val c4 = Cipher.getInstance(raw"AES/GCM/NoPadding")
    val k = new SecretKeySpec(keyBytes, "AES")
    val m = JceMac.getInstance("HmacSHA256")
  }
}
`
	scObs, err := rd.Read(context.Background(), observe.File{Path: "App.scala", Lang: "scala", Content: []byte(sc)})
	if err != nil {
		t.Fatal(err)
	}
	scCalls := map[string]observe.Observation{}
	var scWild string
	for _, o := range scObs {
		if o.Kind == observe.KindImport && strings.HasSuffix(o.Symbol, ".*") {
			scWild = o.Symbol
		}
		if o.Kind == observe.KindCall {
			scCalls[o.Symbol+"@"+o.Raw] = o
		}
	}
	if scWild != "java.security.*" {
		t.Fatalf("scala _ wildcard = %q, want java.security.*", scWild)
	}
	seenSpec, seenMac := false, false
	for _, o := range scObs {
		if o.Kind != observe.KindCall {
			continue
		}
		switch o.Line {
		case 7:
			if o.Symbol != "javax.crypto.Cipher.getInstance" || o.Args[0].Kind != observe.ArgLiteral {
				t.Errorf("scala line 7: %+v", o)
			}
		case 8, 9, 10:
			if o.Args[0].Kind != observe.ArgExpression || o.Args[0].Resolved != "" {
				t.Errorf("scala interpolated string on line %d became literal: %+v", o.Line, o)
			}
		case 11:
			if o.Symbol == "javax.crypto.spec.SecretKeySpec" {
				seenSpec = true
			}
		case 12:
			if o.Symbol == "javax.crypto.Mac.getInstance" {
				seenMac = true
			}
		}
	}
	if !seenSpec || !seenMac {
		t.Fatalf("scala constructor/aliased call missing: spec=%v mac=%v obs=%+v", seenSpec, seenMac, scObs)
	}

	gr := `import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec as KeySpec

def run(bytes, mode) {
    def c = Cipher.getInstance("AES/$mode")
    def k = new KeySpec(bytes, 'AES')
}
`
	grObs, err := rd.Read(context.Background(), observe.File{Path: "App.groovy", Lang: "groovy", Content: []byte(gr)})
	if err != nil {
		t.Fatal(err)
	}
	seenKeySpec := false
	for _, o := range grObs {
		if o.Kind == observe.KindCall && o.Line == 5 {
			if o.Args[0].Kind != observe.ArgExpression || o.Args[0].Resolved != "" {
				t.Errorf("groovy $-string became literal: %+v", o)
			}
		}
		if o.Kind == observe.KindCall && o.Line == 6 && o.Symbol == "javax.crypto.spec.SecretKeySpec" {
			seenKeySpec = true
		}
	}
	if !seenKeySpec {
		t.Fatalf("groovy aliased constructor missing: %+v", grObs)
	}
}

func TestJVMLikeScanAcceptance(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	dir := scanengTree(t, map[string]string{
		"App.kt": `import javax.crypto.Cipher

fun f(mode: String) {
    Cipher.getInstance("DES/ECB/PKCS5Padding")
    Cipher.getInstance("AES/$mode")
}
`,
		"App.scala": `import javax.crypto.Cipher

object App {
  def f(mode: String): Unit = {
    Cipher.getInstance("DES/ECB/PKCS5Padding")
    Cipher.getInstance(s"AES/$mode")
  }
}
`,
		"App.groovy": `import javax.crypto.Cipher

def f() {
    Cipher.getInstance("DES/ECB/PKCS5Padding")
}
`,
		"build.gradle.kts": "dependencies {}\n",
	})
	res, err := scan.Run(context.Background(), dir, kb, scan.DefaultReaders(), scan.Options{
		Strict: true,
		Walk:   walk.Options{Git: walk.GitOff},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Document.Validate(); err != nil {
		t.Fatal(err)
	}
	cov := map[string]string{}
	for _, cf := range res.Document.CoverageFiles {
		cov[cf.File] = cf.Status + ":" + cf.Reason
	}
	for _, file := range []string{"App.kt", "App.scala", "App.groovy"} {
		if cov[file] != "partial:token-reader" {
			t.Errorf("%s coverage = %q, want partial:token-reader", file, cov[file])
		}
	}
	if cov["build.gradle.kts"] != "read:" {
		t.Errorf("build.gradle.kts coverage = %q, want read:", cov["build.gradle.kts"])
	}

	var desKT, unkKT, desSC, unkSC, desGR bool
	for _, f := range res.Document.Findings {
		switch f.File {
		case "App.kt":
			if f.Line == 4 && f.Status == finding.StatusResolved && f.Algorithm == "DES" && f.Mode == "ECB" && slices.Contains(f.Flags, "weak") {
				desKT = true
			}
			if f.Line == 5 && f.Status == finding.StatusUnknown {
				unkKT = true
			}
		case "App.scala":
			if f.Line == 5 && f.Status == finding.StatusResolved && f.Algorithm == "DES" && f.Mode == "ECB" && slices.Contains(f.Flags, "weak") {
				desSC = true
			}
			if f.Line == 6 && f.Status == finding.StatusUnknown {
				unkSC = true
			}
		case "App.groovy":
			if f.Line == 4 && f.Status == finding.StatusResolved && f.Algorithm == "DES" && f.Mode == "ECB" && slices.Contains(f.Flags, "weak") {
				desGR = true
			}
		}
	}
	if !desKT || !unkKT || !desSC || !unkSC || !desGR {
		t.Fatalf("missing expected findings (desKT=%v unkKT=%v desSC=%v unkSC=%v desGR=%v): %+v",
			desKT, unkKT, desSC, unkSC, desGR, res.Document.Findings)
	}

	// Verify CLI --fail-on weak exits 1 on .kt and .scala DES-ECB.
	r := suppressRun(t, dir, "--no-signals", "--fail-on", "weak")
	if r.code != 1 {
		t.Errorf("--fail-on weak exit = %d, want 1\nstdout=%s", r.code, r.stdout)
	}
}
