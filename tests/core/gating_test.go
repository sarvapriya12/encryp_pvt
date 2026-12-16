package core_test

import (
	"context"
	"testing"

	"encrypinv/internal/core/advise"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestGating(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, file, src string
		line            int
		weak, quantum   int
		severity        string
	}{
		{"md5 password with no security name", "app.py", "import hashlib\ndef create_user(password):\n    return hashlib.md5(password.encode())\n", 3, 1, 1, ""},
		{"md5 in test code", "tests/test_app.py", "import hashlib\ndef create_user(password):\n    return hashlib.md5(password.encode())\n", 3, 0, 0, "info"},
		{"sha256 with unknown purpose", "app.py", "import hashlib\ndef bucket(x):\n    return hashlib.sha256(x)\n", 3, 0, 0, "info"},
		{"jwt allowlist permits none", "app.py", "import jwt\njwt.decode(t, k, algorithms=[\"none\", \"HS256\"])\n", 2, 1, 1, ""},
		{"insecure-config signal keeps its severity and gates", "app.py", "import requests\nrequests.get(u, verify=False)\n", 2, 1, 1, "high"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, err := scan.Run(context.Background(), resolveTree(t, map[string]string{tc.file: tc.src}), resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
			if err != nil {
				t.Fatal(err)
			}
			advise.Apply(resolveKB(t), res.Document.Findings, advise.Options{Profile: "nist", AsOf: fixesAsOf})
			fs := res.Document.Findings
			if got := scan.FailOn(fs, "weak"); got != tc.weak {
				t.Errorf("FailOn(weak) = %d, want %d: %+v", got, tc.weak, fs)
			}
			if got := scan.FailOn(fs, "quantum"); got != tc.quantum {
				t.Errorf("FailOn(quantum) = %d, want %d", got, tc.quantum)
			}
			if f := resolveOne(t, res, tc.file, tc.line); tc.severity != "" && f.Severity != tc.severity {
				t.Errorf("severity = %q (%s), want %q", f.Severity, f.SeverityReason, tc.severity)
			}
		})
	}
	t.Run("insecure random named reset_token is reviewed", func(t *testing.T) {
		t.Parallel()
		res := fixesScanAndAdvise(t, map[string]string{"app.py": "import random\ndef forgot(u):\n    reset_token = random.random()\n    return reset_token\n"})
		if f := resolveOne(t, res, "app.py", 3); f.Triage != "review" {
			t.Errorf("triage = %q (%s), want review", f.Triage, f.TriageReason)
		}
	})
}
