package x

import "example.invalid/mine/sha256x"

// ECDSA, DES and RC4 are discussed here.
func f(d []byte) {
	sha256x.Sum(d)
	rsaCount := len(d)
	_ = rsaCount
}
