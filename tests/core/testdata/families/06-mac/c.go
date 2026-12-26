package x

import (
	"crypto/hmac"
	"crypto/sha256"
)

func f(k, iv, d, s []byte) {
	hmac.New(sha256.New, k) // want: HMAC-SHA-256
}
