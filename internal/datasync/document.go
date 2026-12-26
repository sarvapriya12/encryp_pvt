package datasync

import "crypto/ed25519"

// Any file the project signs is a "document": a payload and Ed25519 signatures
// in the envelope format above, under a signing context that names its kind
// ("encrypp-inv data manifest v1", "encrypp app release v1", ...). The context
// is part of what is signed, so a signature made for one kind of document is
// never valid for another. New kinds of signed files use these two functions.

// SignDocument signs payload under context with every signer.
func SignDocument(context string, payload []byte, signers ...Signer) ([]byte, error) {
	return signPayloadIn(context, payload, signers...)
}

// OpenDocument checks the envelope and that one of keys signed the payload
// under context, and returns the payload. It does not look inside the payload:
// the caller applies its own rules (time, version, fields).
func OpenDocument(context string, raw []byte, keys []ed25519.PublicKey) ([]byte, error) {
	env, err := ParseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, verr(ErrNoKeys, "updates stay disabled until the maintainer publishes signing keys")
	}
	payload, err := env.payloadBytes()
	if err != nil {
		return nil, err
	}
	if !signedByAnyIn(context, env, payload, keys) {
		return nil, verr(ErrSignature, "")
	}
	return payload, nil
}

// CheckText keeps terminal control characters out of anything printed later
// (a summary, a title) and bounds its length.
func CheckText(s string) error { return checkSummary(s) }
