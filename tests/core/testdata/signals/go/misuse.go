// Fixture for the signals tests. Intentionally insecure. Never compiled or run.
package fx

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"

	xpbkdf2 "golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
)

func misuse(b cipher.Block, pw, salt []byte) {
	aes.NewCipher([]byte("0123456789abcdef"))
	hmac.New(sha256.New, []byte("secret"))
	cipher.NewCTR(b, []byte("0123456789abcdef"))
	pbkdf2.Key(sha256.New, "hunter2", salt, 600000, 32)
	pbkdf2.Key(sha256.New, string(pw), []byte("salt"), 600000, 32)
	xpbkdf2.Key([]byte("hunter2"), salt, 600000, 32, sha256.New)
	scrypt.Key([]byte("hunter2"), salt, 32768, 8, 1, 32)
	scrypt.Key(pw, []byte("salt"), 32768, 8, 1, 32)
}
