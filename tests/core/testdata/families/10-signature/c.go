package x

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
)

func f(k, iv, d, s []byte) {
	ecdsa.Sign(nil, nil, d)          // want: ECDSA
	ed25519.Sign(k, d)               // want: Ed25519
	rsa.SignPSS(nil, nil, 0, d, nil) // want: RSASSA-PSS
	rsa.SignPKCS1v15(nil, nil, 0, d) // want: RSASSA-PKCS1-v1_5
	dsa.Sign(nil, nil, d)            // want: DSA
}
