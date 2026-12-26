package core_test

import "time"

// perfLimit is the time a performance test allows. Under the race detector
// everything runs about ten times slower, so the allowance grows with it; the
// tests still catch an algorithm that turns quadratic.
func perfLimit(d time.Duration) time.Duration {
	if raceBuild {
		return d * 10
	}
	return d
}
