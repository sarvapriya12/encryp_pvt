package a

import (
	"crypto/rand"
	"crypto/rsa"
	"example.com/other/v2"
)

func f() { rsa.GenerateKey(rand.Reader, pkg.Bits) }
