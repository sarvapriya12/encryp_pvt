package x

import (
	"golang.org/x/crypto/chacha20poly1305"
)

func f(k, iv, d, s []byte) {
	chacha20poly1305.NewX(k) // want: XChaCha20-Poly1305
}
