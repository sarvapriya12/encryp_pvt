package x

import (
	"math/rand"
)

func f(k, iv, d, s []byte) {
	rand.Intn(10) // want: math/rand
}
