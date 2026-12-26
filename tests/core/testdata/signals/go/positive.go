// Fixture for the signals tests. Intentionally insecure. Never built or run.
package fx

import (
	"crypto/tls"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	mrand "math/rand"
)

const Endpoint = "http://api.corp.net/v1"

var Backup = "ftp://files.corp.net/x"

type Conf struct{ Dir string }

func fetch() {
	_, _ = http.Get("http://svc.corp.net/data")
	_ = Conf{Dir: "ldap://dir.corp.net:389"}
	_ = "telnet://box.corp.net:23"
}

func tlsConfig() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}
}

func nested() *http.Transport {
	return &http.Transport{TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
	}}
}

func assign(c *tls.Config) {
	c.InsecureSkipVerify = true
	c.MinVersion = tls.VersionTLS11
}

func sessionToken() int {
	return mrand.Int()
}

func unsigned(claims jwt.Claims) {
	_ = jwt.NewWithClaims(jwt.SigningMethodNone, claims)
}

func dials(dial func(string)) {
	dial("ldap://dir.corp.net:389")
	dial("telnet://box.corp.net:23")
}
