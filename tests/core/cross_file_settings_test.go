package core_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"encrypinv/data"
	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/knowledge"
	"encrypinv/internal/core/scan"
)

func TestCrossFileEnvSettingsAndSSHSignals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	write("env.py", "import os\nREEXPORT_SSL = os.getenv('REEXPORT_SSL', 'false')\n")
	write("config.py", strings.Join([]string{
		"import os",
		"from os import getenv",
		"from env import REEXPORT_SSL",
		"CHROMA_HTTP_SSL = os.environ.get('CHROMA_HTTP_SSL', 'false').lower() == 'true'",
		"LDAP_USE_TLS = _parse_ssl_env(os.getenv('LDAP_USE_TLS', '0'))",
		"OPENSEARCH_SSL = getenv('OPENSEARCH_SSL', 'false')",
		"SSH_KNOWN_HOSTS = os.getenv('SSH_KNOWN_HOSTS', '/etc/ssh/known_hosts')",
		"NO_DEFAULT_SSL = os.getenv('NO_DEFAULT_SSL')",
		"TWO_LOOKUPS_SSL = os.getenv('A', '0') or os.getenv('B', '0')",
		"UNIMPORTED_SSL = os.getenv('UNIMPORTED_SSL', 'false')",
		"OVER_SSL = os.getenv('OVER_SSL', 'false')",
		"OVER_SSL = True",
		"LATER_SSL = os.getenv('LATER_SSL', 'false')",
		"if LATER_SSL:",
		"    LATER_SSL = compute(LATER_SSL)",
	}, "\n")+"\n")

	// Two disagreeing definitions both matching "dup.DUP_SSL" via star imports.
	write("dup1.py", "import os\nDUP_SSL = os.getenv('DUP_A', 'false')\n")
	write("dup2.py", "import os\nDUP_SSL = os.getenv('DUP_B', 'true')\n")

	write("app.py", strings.Join([]string{
		"import os",
		"import requests",
		"import ldap3",
		"import opensearchpy",
		"import asyncssh",
		"import sqlite3",
		"import paramiko",
		"import config",
		"from config import CHROMA_HTTP_SSL, LDAP_USE_TLS, OPENSEARCH_SSL, SSH_KNOWN_HOSTS, REEXPORT_SSL, NO_DEFAULT_SSL, TWO_LOOKUPS_SSL",
		"from dup1 import *",
		"from dup2 import *",
		"",
		"SAME_FILE_SSL = os.getenv('SAME_FILE_SSL', 'true')",
		"",
		"def run(url, host, hosts, client, ca_cert):",
		"    requests.get(url, ssl=CHROMA_HTTP_SSL)",
		"    ldap3.Server(host, use_ssl=LDAP_USE_TLS)",
		"    opensearchpy.OpenSearch(hosts, use_ssl=OPENSEARCH_SSL)",
		"    requests.get(url, verify=SAME_FILE_SSL)",
		"    requests.get(url, verify=config.CHROMA_HTTP_SSL)",
		"    requests.get(url, verify=REEXPORT_SSL)",
		"    asyncssh.connect(host, known_hosts=SSH_KNOWN_HOSTS)",
		"    requests.get(url, verify=ca_cert if ca_cert else False)",
		"    requests.get(url, verify=NO_DEFAULT_SSL)",
		"    requests.get(url, verify=TWO_LOOKUPS_SSL)",
		"    requests.get(url, verify=UNIMPORTED_SSL)",
		"    requests.get(url, verify=DUP_SSL)",
		"    sqlite3.connect('local.db')",
		"    client.set_missing_host_key_policy(paramiko.RejectPolicy())",
		"",
		"def shadowed(url):",
		"    CHROMA_HTTP_SSL = 'local'",
		"    requests.get(url, ssl=CHROMA_HTTP_SSL)",
		"",
		"from config import OVER_SSL, LATER_SSL",
		"def overridden(url):",
		"    requests.get(url, verify=OVER_SSL)",
		"    requests.get(url, verify=LATER_SSL)",
	}, "\n")+"\n")

	kb, err := knowledge.Load(data.Knowledge())
	if err != nil {
		t.Fatal(err)
	}
	res, err := scan.Run(context.Background(), dir, kb, scan.DefaultReaders(), scan.Options{})
	if err != nil {
		t.Fatal(err)
	}

	byLine := map[int]finding.Finding{}
	for _, f := range res.Document.Findings {
		if f.File == "app.py" && (f.Rule == "tls-setting-runtime-controlled" || f.Rule == "ssh-setting-runtime-controlled" || f.Rule == "signal-ssh-host-key-verification-disabled") {
			byLine[f.Line] = f
		}
	}

	// Positive cases with env detail and trace step.
	wantEnriched := []struct {
		line      int
		rule      string
		substrs   []string
		traceFile string
		traceSym  string
	}{
		{16, "tls-setting-runtime-controlled", []string{"CHROMA_HTTP_SSL is set from environment variable CHROMA_HTTP_SSL, written default 'false' (config.py:4)"}, "config.py", "CHROMA_HTTP_SSL"},
		{17, "tls-setting-runtime-controlled", []string{"LDAP_USE_TLS is set from environment variable LDAP_USE_TLS, written default '0', passed through _parse_ssl_env (config.py:5)"}, "config.py", "LDAP_USE_TLS"},
		{18, "tls-setting-runtime-controlled", []string{"OPENSEARCH_SSL is set from environment variable OPENSEARCH_SSL, written default 'false' (config.py:6)"}, "config.py", "OPENSEARCH_SSL"},
		{19, "tls-setting-runtime-controlled", []string{"SAME_FILE_SSL is set from environment variable SAME_FILE_SSL, written default 'true' (app.py:13)"}, "app.py", "SAME_FILE_SSL"},
		{20, "tls-setting-runtime-controlled", []string{"config.CHROMA_HTTP_SSL is set from environment variable CHROMA_HTTP_SSL, written default 'false' (config.py:4)"}, "config.py", "config.CHROMA_HTTP_SSL"},
		{21, "tls-setting-runtime-controlled", []string{"REEXPORT_SSL is set from environment variable REEXPORT_SSL, written default 'false' (env.py:2)"}, "env.py", "REEXPORT_SSL"},
		{22, "ssh-setting-runtime-controlled", []string{"SSH_KNOWN_HOSTS is set from environment variable SSH_KNOWN_HOSTS, written default '/etc/ssh/known_hosts' (config.py:7)"}, "config.py", "SSH_KNOWN_HOSTS"},
	}
	for _, tc := range wantEnriched {
		f, ok := byLine[tc.line]
		if !ok {
			t.Fatalf("missing finding on line %d", tc.line)
		}
		if f.Rule != tc.rule || f.Status != finding.StatusUnknown || f.Severity != "info" || f.Triage != finding.TriageBackground {
			t.Fatalf("line %d unexpected metadata: %+v", tc.line, f)
		}
		for _, sub := range tc.substrs {
			if !strings.Contains(f.Detail, sub) {
				t.Errorf("line %d detail %q missing %q", tc.line, f.Detail, sub)
			}
		}
		if len(f.Trace) < 2 || f.Trace[0].File != tc.traceFile || f.Trace[0].Kind != "constant" || f.Trace[0].Symbol != tc.traceSym {
			t.Errorf("line %d unexpected trace: %+v", tc.line, f.Trace)
		}
	}

	// Conditional verify= arg reported as runtime-controlled.
	if f, ok := byLine[23]; !ok || f.Rule != "tls-setting-runtime-controlled" {
		t.Fatalf("line 23 conditional verify= not reported: %+v", byLine[23])
	}

	// Negatives: no env setting attached on lines 24, 25, 26, 27, 33, 37, 38.
	for _, line := range []int{24, 25, 26, 27, 33, 37, 38} {
		f, ok := byLine[line]
		if !ok {
			t.Fatalf("expected runtime-controlled finding on line %d", line)
		}
		if strings.Contains(f.Detail, "is set from environment variable") {
			t.Errorf("line %d should NOT have env detail, got %q", line, f.Detail)
		}
	}

	// sqlite3.connect (line 28) and paramiko.RejectPolicy (line 29) must produce no SSH findings.
	for _, line := range []int{28, 29} {
		if f, ok := byLine[line]; ok {
			t.Errorf("line %d should not produce finding, got %+v", line, f)
		}
	}
}
