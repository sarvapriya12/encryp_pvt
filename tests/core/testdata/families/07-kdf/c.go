package x

import (
	"crypto/sha256"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

func f(k, iv, d, s []byte) {
	argon2.IDKey(d, s, 1, 65536, 4, 32)      // want: Argon2id
	argon2.Key(d, s, 3, 32768, 4, 32)        // want: Argon2i
	pbkdf2.Key(d, s, 600000, 32, sha256.New) // want: PBKDF2
}
