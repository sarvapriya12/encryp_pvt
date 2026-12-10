// Fixture for the signals tests: nothing here is a candidate. Never built or run.
package fx

import (
	"crypto/rand"
	"crypto/tls"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	mrand "math/rand"
)

// Docs: see http://commented.corp.net/a and ftp://commented.corp.net/b
// tlsConfig used InsecureSkipVerify: true in 2019; removed.

const Secure = "https://api.corp.net/v1"
const Loopback = "http://localhost:8080/health"
const Loopback4 = "http://127.0.0.1:9000/x"
const Loopback6 = "http://[::1]:9000/x"
const Docs1 = "http://example.com/a"
const Docs2 = "http://www.example.org/a"
const Docs3 = "ftp://files.example.net/a"
const Docs4 = "http://192.0.2.10/a"
const Test1 = "http://service.test/a"
const Invalid = "http://svc.example.invalid/a"
const Namespace = "http://www.w3.org/2001/XMLSchema"
const Dtd = "http://www.ibm.com/data/dtd/v11/ibmxhtml1-transitional.dtd"
const Prefix = "http://"
const Template = "http://%s/path"
const Sentence = "Connecting to http://corp.net/x now"
const Ldaps = "ldaps://dir.corp.net:636"
const TelnetLocal = "telnet://127.0.0.1:23"
const Sftp = "sftp://files.corp.net/x"

func check(host string) bool {
	return strings.HasPrefix(host, "http://") || strings.HasPrefix(host, "ftp://")
}

func get() {
	_, _ = http.Get("https://svc.corp.net/data")
	_, _ = http.Get("http://localhost/x")
}

func goodTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: false, MinVersion: tls.VersionTLS12}
}

func token() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func shuffle() int {
	return mrand.Intn(52)
}

func signed(claims jwt.Claims) {
	_ = jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
}
