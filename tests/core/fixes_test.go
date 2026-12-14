package core_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
)

var fixesAsOf = time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)

func fixesScanAndAdvise(t *testing.T, files map[string]string) *scan.Result {
	t.Helper()
	res := resolveScan(t, resolveTree(t, files), scan.Options{})
	advise.Apply(resolveKB(t), res.Document.Findings, advise.Options{
		Profile: "nist",
		AsOf:    fixesAsOf,
	})
	return res
}

func TestFixesEndToEnd(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		files map[string]string
		check func(t *testing.T, res *scan.Result)
	}{
		{
			name: "nginx_and_sshd_called_review_weak",
			files: map[string]string{
				"nginx.conf":  "ssl_protocols TLSv1;\n",
				"sshd_config": "Ciphers 3des-cbc\nMACs hmac-md5\nHostKeyAlgorithms ssh-rsa\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				fs := res.Document.Findings
				if len(fs) < 4 {
					t.Fatalf("got %d findings, want >= 4: %+v", len(fs), fs)
				}
				for _, f := range fs {
					if f.Evidence != "called" {
						t.Errorf("%s:%d (%s): Evidence = %q, want %q", f.File, f.Line, f.Rule, f.Evidence, "called")
					}
					if f.Triage != finding.TriageReview {
						t.Errorf("%s:%d (%s): Triage = %q, want %q", f.File, f.Line, f.Rule, f.Triage, finding.TriageReview)
					}
				}
				if got := scan.FailOn(fs, "weak"); got < 4 {
					t.Errorf("FailOn(weak) = %d, want >= 4 (findings: %+v)", got, fs)
				}
			},
		},
		{
			name: "nginx_example_failon_weak_zero",
			files: map[string]string{
				"nginx.conf.example": "ssl_protocols TLSv1;\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				if got := scan.FailOn(res.Document.Findings, "weak"); got != 0 {
					t.Errorf("FailOn(weak) = %d, want 0 (findings: %+v)", got, res.Document.Findings)
				}
			},
		},
		{
			name: "app_json_tls10",
			files: map[string]string{
				"app.json": `{"ssl_protocols":"TLSv1"}`,
			},
			check: func(t *testing.T, res *scan.Result) {
				for _, f := range res.Document.Findings {
					if f.Algorithm == "TLS-1.0" {
						return
					}
				}
				t.Errorf("missing TLS-1.0 finding; got %+v", res.Document.Findings)
			},
		},
		{
			name: "logo_svg_asset_no_gap",
			files: map[string]string{
				"logo.svg": "<svg></svg>",
			},
			check: func(t *testing.T, res *scan.Result) {
				for _, g := range res.Document.Coverage {
					if g.File == "logo.svg" {
						t.Errorf("unexpected coverage gap for logo.svg: %+v", g)
					}
				}
				for _, cf := range res.Document.CoverageFiles {
					if cf.File == "logo.svg" {
						if cf.Reason != "asset" {
							t.Errorf("logo.svg CoverageFiles reason = %q, want %q", cf.Reason, "asset")
						}
						return
					}
				}
				t.Errorf("missing CoverageFiles entry for logo.svg; got %+v", res.Document.CoverageFiles)
			},
		},
		{
			name: "python_ec_generate_private_key_ambiguous_quantum",
			files: map[string]string{
				"app.py": "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				fs := res.Document.Findings
				f := resolveOne(t, res, "app.py", 2)
				if f.Status != finding.StatusAmbiguous {
					t.Errorf("status = %q, want %q", f.Status, finding.StatusAmbiguous)
				}
				if !slices.Contains(f.Flags, "quantum-vulnerable") {
					t.Errorf("flags = %v, want quantum-vulnerable", f.Flags)
				}
				if f.Severity == "info" || f.Severity == "" {
					t.Errorf("severity = %q, want not \"info\"", f.Severity)
				}
				if got := scan.FailOn(fs, "quantum"); got != 1 {
					t.Errorf("FailOn(quantum) = %d, want 1", got)
				}
				if got := scan.FailOn(fs, "weak"); got != 0 {
					t.Errorf("FailOn(weak) = %d, want 0", got)
				}
			},
		},
		{
			name: "python_hashlib_new_two_assignments_ambiguous",
			files: map[string]string{
				"app.py": "import hashlib\n\ndef digest(x):\n    if x:\n        alg = \"sha256\"\n    else:\n        alg = \"sha512\"\n    return hashlib.new(alg)\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				f := resolveOne(t, res, "app.py", 8)
				if f.Status != finding.StatusAmbiguous {
					t.Errorf("status = %q, want %q", f.Status, finding.StatusAmbiguous)
				}
				if slices.Contains(f.Flags, "weak") {
					t.Errorf("unexpected weak flag in %v", f.Flags)
				}
				if slices.Contains(f.Flags, "quantum-vulnerable") {
					t.Errorf("unexpected quantum-vulnerable flag in %v", f.Flags)
				}
			},
		},
		{
			name: "python_jwt_decode_allowlist_unknown",
			files: map[string]string{
				"app.py": "import jwt\njwt.decode(t, k, algorithms=[\"RS256\", \"HS256\"])\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				fs := res.Document.Findings
				f := resolveOne(t, res, "app.py", 2)
				if f.Status != finding.StatusUnknown {
					t.Errorf("status = %q, want %q", f.Status, finding.StatusUnknown)
				}
				if !slices.Contains(f.Flags, "possible-quantum-vulnerable") {
					t.Errorf("flags = %v, want possible-quantum-vulnerable", f.Flags)
				}
				if f.Severity != "low" {
					t.Errorf("severity = %q, want %q", f.Severity, "low")
				}
				if got := scan.FailOn(fs, "quantum"); got != 1 {
					t.Errorf("FailOn(quantum) = %d, want 1: the allowlist accepts RS256", got)
				}
			},
		},
		{
			name: "python_jwt_decode_dynamic_no_flags",
			files: map[string]string{
				"app.py": "import jwt\njwt.decode(t, k, algorithms=algs)\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				f := resolveOne(t, res, "app.py", 2)
				if len(f.Flags) != 0 {
					t.Errorf("flags = %v, want none", f.Flags)
				}
			},
		},
		{
			name: "python_md5_triage_by_function_name",
			files: map[string]string{
				"app.py": "import hashlib\n\ndef assign_bucket(x):\n    return hashlib.md5(x).hexdigest()\n\ndef design_key(x):\n    return hashlib.md5(x).hexdigest()\n\ndef sign_payload(x):\n    return hashlib.md5(x).hexdigest()\n\ndef verify_token(x):\n    return hashlib.md5(x).hexdigest()\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				want := []struct {
					line   int
					triage string
				}{
					{4, finding.TriageReview}, // a broken digest is reviewed whatever its purpose
					{7, finding.TriageReview}, // a broken digest is reviewed whatever its purpose
					{10, finding.TriageReview},
					{13, finding.TriageReview},
				}
				for _, w := range want {
					f := resolveOne(t, res, "app.py", w.line)
					if f.Triage != w.triage {
						t.Errorf("app.py:%d: triage = %q, want %q", w.line, f.Triage, w.triage)
					}
				}
			},
		},
		{
			name: "java_overloads_no_generateSecret_finding",
			files: map[string]string{
				"A.java": "class A {\n    javax.crypto.SecretKeyFactory f() {\n        return null;\n    }\n    int f(int x) {\n        return x;\n    }\n    void m(java.security.spec.KeySpec s) throws Exception {\n        f().generateSecret(s);\n    }\n}\n",
			},
			check: func(t *testing.T, res *scan.Result) {
				for _, f := range res.Document.Findings {
					if strings.Contains(f.Rule, "generateSecret") {
						t.Errorf("unexpected generateSecret finding: %+v", f)
					}
				}
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res := fixesScanAndAdvise(t, tc.files)
			tc.check(t, res)
		})
	}
}
