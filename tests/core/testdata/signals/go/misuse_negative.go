// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
package fx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"

	"golang.org/x/crypto/scrypt"
)

func misuseNegative(b cipher.Block, key, pw []byte) {
	iv := make([]byte, 16)
	rand.Read(iv)
	cipher.NewCTR(b, iv)
	aes.NewCipher(key)
	scrypt.Key(pw, key, 32768, 8, 1, 32)
}
