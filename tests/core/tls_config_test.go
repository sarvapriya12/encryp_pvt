package core_test

import (
	"context"
	"strings"
	"testing"

	"encrypinv/internal/core/finding"
	"encrypinv/internal/core/scan"
	"encrypinv/internal/core/walk"
)

func TestTLSVerificationDefaultOff(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"default_off.py": `import os
a = os.getenv('OPENSEARCH_CERT_VERIFY', 'false')
b = os.environ.get('X_VERIFY_SSL', 'False')
c = os.getenv('VALIDATE_CERT', '0')
d = os.getenv('TLS_VERIFY', 'no')
e = os.getenv('CERT_VERIFY', 'off')
f = os.getenv('VERIFY_SSL', default='false')
`,
		"default_on_or_unrelated.py": `import os
ok1 = os.getenv('OPENSEARCH_CERT_VERIFY', 'true')
ok2 = os.environ.get('X_VERIFY_SSL', 'True')
ok3 = os.getenv('UNVERIFIED_FLAG', 'false')
ok4 = os.getenv('OTHER_SETTING', 'false')
`,
	})
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	var offCount int
	for _, f := range res.Document.Findings {
		if f.Rule != "tls-verification-default-off" {
			continue
		}
		if f.File == "default_on_or_unrelated.py" {
			t.Fatalf("unexpected tls-verification-default-off finding in %s: %+v", f.File, f)
		}
		if f.Severity != "medium" || f.Confidence != "medium" || len(f.Flags) != 1 || f.Flags[0] != "insecure-config" {
			t.Fatalf("unexpected finding metadata: %+v", f)
		}
		if !strings.Contains(f.Detail, "unless") {
			t.Fatalf("expected detail to explain verification is off unless set, got %q", f.Detail)
		}
		offCount++
	}
	if offCount != 6 {
		t.Fatalf("got %d tls-verification-default-off findings, want 6; all=%+v", offCount, res.Document.Findings)
	}
}

func TestTLSSettingRuntimeControlled(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"runtime.py": `import os
import requests
import aiohttp
import chromadb
import opensearchpy
import httpx
import mcp

REQUESTS_VERIFY = os.getenv('REQUESTS_VERIFY', 'true')
AIOHTTP_CLIENT_SESSION_SSL = True
CHROMA_HTTP_SSL = True

def run(self, verify, verify_ssl):
    requests.get('https://api.corp.net', verify=REQUESTS_VERIFY)
    aiohttp.ClientSession(ssl=AIOHTTP_CLIENT_SESSION_SSL)
    chromadb.HttpClient(ssl=CHROMA_HTTP_SSL)
    opensearchpy.OpenSearch(verify_certs=verify)
    httpx.Client(verify=self.verify_ssl)
    mcp.sse_client('https://api.corp.net', verify_ssl=verify_ssl)
`,
		"ignored_values.py": `import requests
import aiohttp

def run(ssl_context):
    aiohttp.ClientSession(ssl=ssl_context)
    requests.get('https://api.corp.net', verify=get_verify())
    requests.get('https://api.corp.net', verify=True)
    requests.get('https://api.corp.net', verify=False)
    requests.get('https://api.corp.net', verify=None)
`,
		"no_http_import.py": `from local_helper import make_client

def run(verify):
    make_client(verify=verify)
`,
	})
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	var runtimeFindings []finding.Finding
	for _, f := range res.Document.Findings {
		if f.Rule != "tls-setting-runtime-controlled" {
			continue
		}
		if f.File != "runtime.py" {
			t.Fatalf("unexpected tls-setting-runtime-controlled finding in %s: %+v", f.File, f)
		}
		if f.Severity != "info" || f.Status != finding.StatusUnknown || len(f.Flags) != 0 {
			t.Fatalf("unexpected severity/status/flags: %+v", f)
		}
		if f.Triage != finding.TriageBackground || f.TriageReason != "inventory-only" {
			t.Fatalf("expected background/inventory-only triage, got %s/%s", f.Triage, f.TriageReason)
		}
		runtimeFindings = append(runtimeFindings, f)
	}
	if len(runtimeFindings) != 6 {
		t.Fatalf("got %d tls-setting-runtime-controlled findings, want 6; findings=%+v", len(runtimeFindings), runtimeFindings)
	}
	wantVars := []string{"REQUESTS_VERIFY", "AIOHTTP_CLIENT_SESSION_SSL", "CHROMA_HTTP_SSL", "verify", "self.verify_ssl", "verify_ssl"}
	for _, v := range wantVars {
		found := false
		for _, f := range runtimeFindings {
			if strings.Contains(f.Detail, v) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected detail naming variable %q in %+v", v, runtimeFindings)
		}
	}
	if n := scan.FailOn(runtimeFindings, scan.FailWeak); n != 0 {
		t.Fatalf("FailOn(weak) = %d, want 0", n)
	}
	if n := scan.FailOn(runtimeFindings, scan.FailQuantum); n != 0 {
		t.Fatalf("FailOn(quantum) = %d, want 0", n)
	}
}

func TestKeycloakAndOAuth2Bindings(t *testing.T) {
	t.Parallel()
	dir := resolveTree(t, map[string]string{
		"KeycloakAuth.java": `import org.keycloak.crypto.ECDSASignatureSignerContext;
import org.keycloak.crypto.ECDSASignatureVerifierContext;

public class KeycloakAuth {
    void use(Object key) {
        new ECDSASignatureSignerContext(key);
        new ECDSASignatureVerifierContext(key);
    }
}
`,
		"oauth_client.go": `package auth

import (
	"context"
	"golang.org/x/oauth2"
)

func exchange(ctx context.Context, code string) {
	var cfg *oauth2.Config
	_, _ = cfg.Exchange(ctx, code)
}
`,
	})
	res, err := scan.Run(context.Background(), dir, resolveKB(t), scan.DefaultReaders(), scan.Options{Walk: walk.Options{Git: walk.GitOff}})
	if err != nil {
		t.Fatal(err)
	}
	var sawSign, sawVerify, sawExchange bool
	for _, f := range res.Document.Findings {
		switch {
		case f.File == "KeycloakAuth.java" && f.Algorithm == "ECDSA" && f.Role == "sign":
			sawSign = true
		case f.File == "KeycloakAuth.java" && f.Algorithm == "ECDSA" && f.Role == "verify":
			sawVerify = true
		case f.File == "oauth_client.go" && f.Status == finding.StatusUnknown && f.Kind == finding.KindControl:
			sawExchange = true
		}
	}
	if !sawSign || !sawVerify || !sawExchange {
		t.Fatalf("sawSign=%v sawVerify=%v sawExchange=%v; findings=%+v", sawSign, sawVerify, sawExchange, res.Document.Findings)
	}
}
