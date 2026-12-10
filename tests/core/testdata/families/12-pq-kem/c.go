package x

import (
	"crypto/mlkem"
)

func f(k, iv, d, s []byte) {
	mlkem.GenerateKey768()  // want: ML-KEM-768
	mlkem.GenerateKey1024() // want: ML-KEM-1024
}
