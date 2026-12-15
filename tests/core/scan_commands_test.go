package core_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"encrypinv/internal/core/observe"
	"encrypinv/internal/core/readers/shell"
)

// openssl and ssh-keygen commands are read from shell scripts and Dockerfiles,
// and lists of algorithm names from YAML. Comments, quoted text, here-documents
// and lists of other things say nothing.
func TestCommandsAndLists(t *testing.T) {
	t.Parallel()
	kb := resolveKB(t)
	tests := []struct {
		name, file, src string
		want            []string
	}{
		{"req", "a.sh", "openssl req -x509 -newkey rsa:1024 -sha1 -out c.pem\n", []string{"RSA/1024", "SHA-1"}},
		{"continued", "a.sh", "openssl genpkey -algorithm RSA \\\n  -pkeyopt rsa_keygen_bits:3072\n", []string{"RSA/3072"}},
		{"genrsa", "a.sh", "sudo openssl genrsa -out k 2048\n", []string{"RSA/2048"}},
		{"size from a variable", "a.sh", "BITS=2048; openssl genrsa $BITS\n", []string{"RSA"}},
		{"ssh-keygen", "a.sh", "ssh-keygen -q -t rsa -b 1024 -f k -N ''\n", []string{"RSA/1024"}},
		{"reading a key", "a.sh", "ssh-keygen -l -f k.pub\nopenssl x509 -in c.pem -noout -text\n", nil},
		{"not run", "a.sh", "# openssl genrsa 512\necho \"openssl genrsa 512\"\ncat <<EOF\nopenssl genrsa 512\nEOF\n", nil},
		{"after a here-document", "a.sh", "cat <<'EOF'\ntext\nEOF\nopenssl dhparam -out d 1024\n", []string{"DH/1024"}},
		{"dockerfile", "Dockerfile", "FROM alpine\nRUN apk add openssl && \\\n    openssl req -newkey rsa:1024 \\\n    # why\n    -sha1 -out c\n", []string{"RSA/1024", "SHA-1"}},
		{"yaml list", "v.yml", "ssh_ciphers_66_default:\n  - aes128-cbc\n  - \"{{ extra }}\"\nssh_macs:\n- hmac-sha2-256-etm@openssh.com\n", []string{"AES/128", "HMAC-SHA-256"}},
		{"yaml inline list", "v.yml", "sshd_kex: [diffie-hellman-group1-sha1]\n", []string{"ssh-dh-group1-sha1"}},
		{"other lists", "v.yml", "macs:\n  - 00:11:22\ncolours:\n  - rc4\n", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := flowAnswers(t, kb, tc.file, tc.src)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Errorf("got %v, want %v\n%s", got, tc.want, tc.src)
			}
		})
	}
}

func FuzzShellReader(f *testing.F) {
	for _, s := range []string{
		"openssl req -newkey rsa:1024 -sha1\n", "cat <<EOF\nx\nEOF\nssh-keygen -t dsa", "openssl genrsa \\\n\\", "\"unterminated $( ` # <<",
		"<<- 'A'\r\nopenssl -", "openssl\n", "openssl genpkey -pkeyopt : -algorithm",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		obs, err := shell.Reader{}.WithData(testReaderData(t)).Read(context.Background(), observe.File{Path: "a.sh", Lang: shell.Lang, Content: src})
		if err != nil {
			t.Fatal(err)
		}
		lines := bytes.Count(src, []byte("\n")) + 1
		for _, o := range obs {
			if o.Line < 1 || o.Line > lines || o.Col < 1 {
				t.Fatalf("position %d:%d outside %d lines", o.Line, o.Col, lines)
			}
		}
	})
}
