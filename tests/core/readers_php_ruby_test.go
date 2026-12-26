package core_test

import (
	"context"
	"slices"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/cfamily"
	"encrypinv/internal/core/readers/php"
	"encrypinv/internal/core/readers/ruby"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestCFamilyLexPHPRubyArrowsCommentsAndInterpolation(t *testing.T) {
	t.Parallel()

	// Verify how -> lexes in PHP.
	arrowToks := cfamily.Lex([]byte("$obj->md5($x)"), "php")
	var got []string
	for _, tk := range arrowToks {
		got = append(got, string(tk.Kind)+":"+tk.Text)
	}
	want := []string{"i:$obj", "p:-", "p:>", "i:md5", "p:(", "i:$x", "p:)"}
	if !slices.Equal(got, want) {
		t.Fatalf("php -> tokens = %v, want %v", got, want)
	}

	// # comments and interpolation in PHP.
	phpToks := cfamily.Lex([]byte("# md5($x)\n\"aes-$mode\"\n'des-ecb'\n"), "php")
	if len(phpToks) != 2 {
		t.Fatalf("php tokens = %+v, want 2 strings (comment skipped)", phpToks)
	}
	if phpToks[0].Kind != 't' || phpToks[1].Kind != 's' {
		t.Fatalf("php string kinds = %c, %c; want t, s", phpToks[0].Kind, phpToks[1].Kind)
	}

	// # comments (not #{) and #{ interpolation in Ruby.
	rbToks := cfamily.Lex([]byte("# Digest::MD5.hexdigest(x)\n\"AES-#{mode}\"\n'#{literal}'\n"), "ruby")
	if len(rbToks) != 3 {
		t.Fatalf("ruby tokens = %+v, want 3 tokens (comment skipped, hole lexed)", rbToks)
	}
	if rbToks[0].Kind != 't' || rbToks[1].Kind != 'i' || rbToks[1].Text != "mode" || rbToks[2].Kind != 's' {
		t.Fatalf("ruby tokens = %+v, want t, i:mode, s", rbToks)
	}
	// #{ outside a string is not a Ruby comment.
	rbHashBrace := cfamily.Lex([]byte("#{\n"), "ruby")
	if len(rbHashBrace) != 2 || rbHashBrace[0].Text != "#" || rbHashBrace[1].Text != "{" {
		t.Fatalf("ruby #{ outside string = %+v, want # and {", rbHashBrace)
	}

	// Ruby does not treat // or /* as comments.
	rbSlash := cfamily.Lex([]byte("x = /a/*2\nmd5(y)\n"), "ruby")
	foundMD5 := false
	for _, tk := range rbSlash {
		if tk.Kind == 'i' && tk.Text == "md5" {
			foundMD5 = true
		}
	}
	if !foundMD5 {
		t.Fatalf("ruby slash lexed as comment: %+v", rbSlash)
	}
}

func TestPHPReaderMethodsAndLeadingBackslash(t *testing.T) {
	t.Parallel()
	rd := observe.Checked(php.New())
	src := `<?php
# md5($ignored);
$a = md5($x);
$b = \md5($x);
$c = $obj->md5($x);
$d = $obj?->md5($x);
$e = openssl_encrypt($d, "aes-$mode", $k);
`
	obs, err := rd.Read(context.Background(), observe.File{Path: "app.php", Lang: "php", Content: []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	byLine := map[int][]observe.Observation{}
	for _, o := range obs {
		if o.Kind == observe.KindCall {
			byLine[o.Line] = append(byLine[o.Line], o)
		}
	}
	if len(byLine[2]) != 0 {
		t.Errorf("comment produced call: %+v", byLine[2])
	}
	if len(byLine[3]) != 1 || byLine[3][0].Symbol != "md5" {
		t.Errorf("line 3 md5 = %+v", byLine[3])
	}
	if len(byLine[4]) != 1 || byLine[4][0].Symbol != "md5" {
		t.Errorf("line 4 \\md5 = %+v", byLine[4])
	}
	if len(byLine[5]) != 1 || byLine[5][0].Symbol != "$obj.md5" {
		t.Errorf("line 5 $obj->md5 = %+v, want $obj.md5", byLine[5])
	}
	if len(byLine[6]) != 1 || byLine[6][0].Symbol != "$obj.md5" {
		t.Errorf("line 6 $obj?->md5 = %+v, want $obj.md5", byLine[6])
	}
	if len(byLine[7]) != 1 || byLine[7][0].Args[1].Kind != observe.ArgExpression {
		t.Errorf("line 7 $-string = %+v", byLine[7])
	}
}

func TestRubyReaderChainsAndParensRule(t *testing.T) {
	t.Parallel()
	rd := observe.Checked(ruby.New())
	src := `require 'openssl'
Digest::MD5.hexdigest(x)
Digest::MD5.hexdigest x
OpenSSL::PKey::RSA.new(1024)
`
	obs, err := rd.Read(context.Background(), observe.File{Path: "app.rb", Lang: "ruby", Content: []byte(src)})
	if err != nil {
		t.Fatal(err)
	}
	var calls []observe.Observation
	for _, o := range obs {
		if o.Kind == observe.KindCall {
			calls = append(calls, o)
		}
	}
	if len(calls) != 2 || calls[0].Line != 2 || calls[0].Symbol != "Digest::MD5.hexdigest" ||
		calls[1].Line != 4 || calls[1].Symbol != "OpenSSL::PKey::RSA.new" {
		t.Fatalf("ruby calls = %+v", calls)
	}
}

func TestPHPRubyScanAcceptance(t *testing.T) {
	t.Parallel()
	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	dir := scanengTree(t, map[string]string{
		"app.php": `<?php
$c = openssl_encrypt($d, 'des-ecb', $k);
$h1 = md5($x);
$h2 = $obj->md5($x);
$pw = password_hash($p, PASSWORD_DEFAULT);
`,
		"app.rb": `require 'digest'
require 'openssl'
h = Digest::MD5.hexdigest(x)
k = OpenSSL::PKey::RSA.new(1024)
`,
		"Gemfile": "gem 'rails'\n",
	})
	res, err := scan.Run(context.Background(), dir, kb, scan.DefaultReaders(), scan.Options{
		Strict:    true,
		NoSignals: true,
		Walk:      walk.Options{Git: walk.GitOff},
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
	if cov["app.php"] != "read:" {
		t.Errorf("app.php coverage = %q, want read:", cov["app.php"])
	}
	if cov["app.rb"] != "partial:token-reader" {
		t.Errorf("app.rb coverage = %q, want partial:token-reader", cov["app.rb"])
	}
	if cov["Gemfile"] != "read:" {
		t.Errorf("Gemfile coverage = %q, want read:", cov["Gemfile"])
	}

	var phpDES, phpMD5, phpPWUnknown, rbMD5, rbRSA bool
	for _, f := range res.Document.Findings {
		switch {
		case f.File == "app.php" && f.Line == 2 && f.Status == finding.StatusResolved && f.Algorithm == "DES" && f.Mode == "ECB":
			phpDES = true
		case f.File == "app.php" && f.Line == 3 && f.Status == finding.StatusResolved && f.Algorithm == "MD5":
			phpMD5 = true
		case f.File == "app.php" && f.Line == 4:
			t.Errorf("$obj->md5($x) must not be matched: %+v", f)
		case f.File == "app.php" && f.Line == 5 && f.Status == finding.StatusUnknown:
			phpPWUnknown = true
		case f.File == "app.rb" && f.Line == 3 && f.Status == finding.StatusResolved && f.Algorithm == "MD5":
			rbMD5 = true
		case f.File == "app.rb" && f.Line == 4 && f.Status == finding.StatusResolved && f.Algorithm == "RSA" && f.KeyBits == 1024:
			rbRSA = true
		}
	}
	if !phpDES || !phpMD5 || !phpPWUnknown || !rbMD5 || !rbRSA {
		t.Fatalf("missing acceptance findings (phpDES=%v phpMD5=%v phpPWUnknown=%v rbMD5=%v rbRSA=%v): %+v",
			phpDES, phpMD5, phpPWUnknown, rbMD5, rbRSA, res.Document.Findings)
	}

	// Verify --fail-on weak exits 1 on PHP and Ruby weak findings separately.
	phpDir := scanengTree(t, map[string]string{
		"a.php": "<?php openssl_encrypt($d,'des-ecb',$k);\nmd5($x);\n",
	})
	if r := suppressRun(t, phpDir, "--no-signals", "--fail-on", "weak"); r.code != 1 {
		t.Errorf("PHP --fail-on weak exit = %d, want 1\nstdout=%s", r.code, r.stdout)
	}
	rbDir := scanengTree(t, map[string]string{
		"a.rb": "Digest::MD5.hexdigest(x)\nOpenSSL::PKey::RSA.new(1024)\n",
	})
	if r := suppressRun(t, rbDir, "--no-signals", "--fail-on", "weak"); r.code != 1 {
		t.Errorf("Ruby --fail-on weak exit = %d, want 1\nstdout=%s", r.code, r.stdout)
	}
}
