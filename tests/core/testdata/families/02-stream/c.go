package x

import (
	"crypto/rc4"
	"golang.org/x/crypto/chacha20"
)

func f(k, iv, d, s []byte) {
	rc4.NewCipher(k)                         // want: RC4
	chacha20.NewUnauthenticatedCipher(k, iv) // want: ChaCha20
}
