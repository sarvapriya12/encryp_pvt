package a

import (
	"crypto/rand"
	"crypto/rsa"
	"example.com/pkg/v2"
)

func f() { rsa.GenerateKey(rand.Reader, pkg.Bits) }
