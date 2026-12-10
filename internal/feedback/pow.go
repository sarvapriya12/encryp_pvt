package feedback

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"strconv"
	"strings"
)

// Proof of work. Turnstile cannot run from a CLI, so a request must carry a
// hashcash-style token bound to its own body and to the time:
//
//	X-Encryp-PoW: 1:<bits>:<unix-seconds>:<nonce>
//
// The token is valid when SHA-256 of
//
//	"encryp-feedback-pow-v1\n" + <unix-seconds> + "\n" + hex(sha256(body)) + "\n" + <nonce>
//
// has at least <bits> leading zero bits, <bits> is at least the server minimum
// and the timestamp is within the server's clock-skew window. The token holds
// no information about the user; it is derived from the body and the clock.
// The Worker implements the same check in deploy/feedback-worker/src/logic.ts;
// a shared test vector in both test suites keeps them in step.
const (
	PoWHeader        = "X-Encryp-PoW"
	powVersion       = "1"
	powDomain        = "encryp-feedback-pow-v1\n"
	DefaultPoWBits   = 20
	MaxPoWBits       = 26 // the client refuses to work harder than this
	powCheckInterval = 4096
)

func powPrefix(ts int64, body []byte) []byte {
	sum := sha256.Sum256(body)
	return []byte(powDomain + strconv.FormatInt(ts, 10) + "\n" + hex.EncodeToString(sum[:]) + "\n")
}

func leadingZeroBits(sum [32]byte) int {
	n := 0
	for _, b := range sum {
		if b == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(b)
	}
	return n
}

// PoWValue formats a header value.
func PoWValue(nbits int, ts int64, nonce uint64) string {
	return powVersion + ":" + strconv.Itoa(nbits) + ":" + strconv.FormatInt(ts, 10) + ":" + strconv.FormatUint(nonce, 10)
}

// SolvePoW searches for a nonce. It checks ctx every few thousand attempts.
func SolvePoW(ctx context.Context, body []byte, ts int64, nbits int) (string, error) {
	if nbits < 0 || nbits > MaxPoWBits {
		return "", fmt.Errorf("proof-of-work difficulty %d is outside 0..%d", nbits, MaxPoWBits)
	}
	prefix := powPrefix(ts, body)
	buf := make([]byte, 0, len(prefix)+20)
	for nonce := uint64(0); ; nonce++ {
		if nonce%powCheckInterval == 0 {
			if err := ctx.Err(); err != nil {
				return "", err
			}
		}
		buf = strconv.AppendUint(append(buf[:0], prefix...), nonce, 10)
		if leadingZeroBits(sha256.Sum256(buf)) >= nbits {
			return PoWValue(nbits, ts, nonce), nil
		}
	}
}

// VerifyPoW checks a header value the way the Worker does. The client never
// needs it; tests use it to confirm what SolvePoW produced.
func VerifyPoW(value string, body []byte, now int64, minBits int, skewSeconds int64) error {
	parts := strings.Split(value, ":")
	if len(parts) != 4 || parts[0] != powVersion {
		return errors.New("malformed proof-of-work value")
	}
	nbits, err := strconv.Atoi(parts[1])
	if err != nil || nbits < minBits || nbits > 64 {
		return errors.New("proof-of-work difficulty too low")
	}
	ts, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return errors.New("malformed proof-of-work timestamp")
	}
	if d := now - ts; d > skewSeconds || -d > skewSeconds {
		return errors.New("proof-of-work timestamp outside the allowed window")
	}
	if _, err := strconv.ParseUint(parts[3], 10, 64); err != nil {
		return errors.New("malformed proof-of-work nonce")
	}
	sum := sha256.Sum256(append(powPrefix(ts, body), parts[3]...))
	if leadingZeroBits(sum) < nbits {
		return errors.New("proof-of-work does not meet its stated difficulty")
	}
	return nil
}
