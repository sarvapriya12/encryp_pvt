package a

import (
	"crypto/rand"
	"crypto/rsa"
)

func f() { rsa.GenerateKey(rand.Reader, Bits) }
