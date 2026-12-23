// Package datasync ships the knowledge data separately from the binary: a
// signed manifest plus a data-only bundle, verified offline, activated
// atomically, with the baseline embedded in the binary as the fallback.
//
// This is one of the two packages allowed to use the network (the other is
// internal/feedback). Everything here that touches the network lives in
// fetch.go; the rest is pure and testable without a socket.
//
// The bundle contains JSON data only. It never contains code, and proof models
// (the proof engine's models, fingerprints and claim gate) are never part of it.
package datasync

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"
)

// Format numbers. A tool that reads format 1 rejects anything else.
const (
	ManifestFormat = 1

	// MaxManifestBytes caps the envelope read from the network or a file.
	MaxManifestBytes = 64 * 1024
	// MaxValidity is the longest life a manifest may claim. A manifest that
	// never expires would defeat freeze protection, so a signed expires_at
	// further away than this is rejected.
	MaxValidity = 400 * 24 * time.Hour
	// ClockSkew is how far in the future issued_at may be.
	ClockSkew = 24 * time.Hour

	signContext = "encrypp-inv data manifest v1\n"

	SeverityNormal   = "normal"
	SeverityCritical = "critical"
)

// Sentinel errors. VerifyError wraps one of them, so callers use errors.Is.
var (
	ErrMalformed   = errors.New("manifest is malformed")
	ErrNoKeys      = errors.New("no signing keys are embedded in this build")
	ErrSignature   = errors.New("manifest signature is not valid for any embedded key")
	ErrExpired     = errors.New("manifest has expired")
	ErrNotYetValid = errors.New("manifest was issued in the future")
	ErrRollback    = errors.New("manifest version is older than the data in use")
	ErrUpToDate    = errors.New("manifest version equals the data in use")
	ErrToolTooOld  = errors.New("this tool is older than the data requires")
	ErrSchema      = errors.New("data schema version is not supported by this tool")
	ErrBundle      = errors.New("bundle does not match the signed manifest")
)

// VerifyError carries a sentinel kind plus a specific detail.
type VerifyError struct {
	Kind   error
	Detail string
}

func (e *VerifyError) Error() string {
	if e.Detail == "" {
		return e.Kind.Error()
	}
	return e.Kind.Error() + ": " + e.Detail
}
func (e *VerifyError) Unwrap() error { return e.Kind }

func verr(kind error, format string, a ...any) error {
	return &VerifyError{Kind: kind, Detail: fmt.Sprintf(format, a...)}
}

// Manifest is the signed statement about one bundle.
type Manifest struct {
	Format         int       `json:"format"`
	Version        string    `json:"version"` // monotonic dotted integers, e.g. 2026.12.1
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	SchemaVersion  int       `json:"schema_version"`             // knowledge data schema the bundle uses
	MinToolVersion string    `json:"min_tool_version,omitempty"` // oldest tool that may use it
	Severity       string    `json:"severity"`                   // normal or critical
	Summary        string    `json:"summary"`                    // short, plain text
	Bundle         BundleRef `json:"bundle"`
}

// BundleRef pins the bundle by name, hash and size. Because it sits inside the
// signed payload, a bundle cannot be swapped for another one (mix-and-match).
type BundleRef struct {
	Name   string `json:"name"`   // a plain file name next to the manifest
	SHA256 string `json:"sha256"` // lower-case hex
	Size   int64  `json:"size"`
}

// Envelope is the manifest file on disk and on the server. The signature
// covers the decoded payload bytes exactly as stored, so no canonical JSON
// form is needed.
type Envelope struct {
	Format     int         `json:"format"`
	Payload    string      `json:"payload"` // base64 (standard) of the manifest JSON
	Signatures []Signature `json:"signatures"`
}

// Signature is one Ed25519 signature. Key is a label (primary, backup); the
// verifier tries every embedded key, so the label is informational.
type Signature struct {
	Key string `json:"key"`
	Sig string `json:"sig"` // base64 (standard)
}

var (
	bundleNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.json$`)
	sha256RE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	keyLabelRE   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)
	fileNameRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`) // a plain file name, no folders
)

// ParseEnvelope decodes the outer file. It does not check any signature.
func ParseEnvelope(raw []byte) (*Envelope, error) {
	if len(raw) == 0 || len(raw) > MaxManifestBytes {
		return nil, verr(ErrMalformed, "envelope is %d bytes (limit %d)", len(raw), MaxManifestBytes)
	}
	var e Envelope
	if err := strictJSON(raw, &e); err != nil {
		return nil, verr(ErrMalformed, "envelope: %v", err)
	}
	if e.Format != ManifestFormat {
		return nil, verr(ErrMalformed, "envelope format %d, this tool reads %d", e.Format, ManifestFormat)
	}
	if len(e.Signatures) == 0 || len(e.Signatures) > 4 {
		return nil, verr(ErrMalformed, "envelope must carry 1 to 4 signatures, has %d", len(e.Signatures))
	}
	for _, s := range e.Signatures {
		if !keyLabelRE.MatchString(s.Key) {
			return nil, verr(ErrMalformed, "bad signature label %q", s.Key)
		}
	}
	return &e, nil
}

// payloadBytes decodes the base64 payload with a size bound.
func (e *Envelope) payloadBytes() ([]byte, error) {
	if base64.StdEncoding.DecodedLen(len(e.Payload)) > MaxManifestBytes {
		return nil, verr(ErrMalformed, "payload too large")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(e.Payload)
	if err != nil {
		return nil, verr(ErrMalformed, "payload is not valid base64")
	}
	return b, nil
}

// ParseManifest decodes and validates the payload. It checks syntax and
// internal consistency only; signatures, time and version rules are applied by
// VerifyManifest. It never panics on any input.
func ParseManifest(payload []byte) (*Manifest, error) {
	var m Manifest
	if err := strictJSON(payload, &m); err != nil {
		return nil, verr(ErrMalformed, "%v", err)
	}
	if err := m.validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

func (m *Manifest) validate() error {
	if m.Format != ManifestFormat {
		return verr(ErrMalformed, "manifest format %d, this tool reads %d", m.Format, ManifestFormat)
	}
	if _, err := ParseVersion(m.Version); err != nil {
		return verr(ErrMalformed, "%v", err)
	}
	if m.IssuedAt.IsZero() || m.ExpiresAt.IsZero() {
		return verr(ErrMalformed, "issued_at and expires_at are required")
	}
	if !m.ExpiresAt.After(m.IssuedAt) {
		return verr(ErrMalformed, "expires_at is not after issued_at")
	}
	if m.ExpiresAt.Sub(m.IssuedAt) > MaxValidity {
		return verr(ErrMalformed, "validity exceeds the maximum of %d days", int(MaxValidity/(24*time.Hour)))
	}
	if m.SchemaVersion < 1 || m.SchemaVersion > 1<<20 {
		return verr(ErrMalformed, "schema_version %d out of range", m.SchemaVersion)
	}
	if m.MinToolVersion != "" {
		if _, err := ParseVersion(m.MinToolVersion); err != nil {
			return verr(ErrMalformed, "min_tool_version: %v", err)
		}
	}
	if m.Severity != SeverityNormal && m.Severity != SeverityCritical {
		return verr(ErrMalformed, "severity %q is not normal or critical", m.Severity)
	}
	if err := checkSummary(m.Summary); err != nil {
		return err
	}
	if !bundleNameRE.MatchString(m.Bundle.Name) {
		return verr(ErrMalformed, "bundle name %q is not a plain file name", m.Bundle.Name)
	}
	if !sha256RE.MatchString(m.Bundle.SHA256) {
		return verr(ErrMalformed, "bundle sha256 is not 64 lower-case hex digits")
	}
	if m.Bundle.Size < 1 || m.Bundle.Size > MaxBundleBytes {
		return verr(ErrMalformed, "bundle size %d outside 1..%d", m.Bundle.Size, int64(MaxBundleBytes))
	}
	return nil
}

// checkSummary keeps terminal control characters out of anything we later print.
func checkSummary(s string) error {
	if !utf8.ValidString(s) {
		return verr(ErrMalformed, "summary is not valid UTF-8")
	}
	if n := utf8.RuneCountInString(s); n > MaxSummaryRunes {
		return verr(ErrMalformed, "summary has %d characters (limit %d)", n, MaxSummaryRunes)
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return verr(ErrMalformed, "summary contains a non-printable character (U+%04X)", r)
		}
	}
	return nil
}

// strictJSON decodes exactly one JSON object and rejects unknown fields and
// trailing data.
func strictJSON(raw []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data after the JSON object")
	}
	return nil
}

// Policy is everything VerifyManifest needs besides the manifest bytes.
type Policy struct {
	Keys           []ed25519.PublicKey
	Now            time.Time
	ToolVersion    string // as reported by the build; unreadable versions skip the min_tool_version check
	SchemaVersion  int    // knowledge schema this tool reads; 0 skips the check
	CurrentVersion string // data version in use; "" skips the rollback check
	AllowExpired   bool   // true when re-checking data that is already installed
}

// VerifyManifest checks, in order: envelope syntax, an Ed25519 signature from
// an embedded key, payload syntax, issue and expiry time, schema version,
// minimum tool version, and rollback against the version in use. Equal to the
// current version yields ErrUpToDate (not an attack, just nothing to do).
func VerifyManifest(raw []byte, p Policy) (*Manifest, error) {
	env, err := ParseEnvelope(raw)
	if err != nil {
		return nil, err
	}
	if len(p.Keys) == 0 {
		return nil, verr(ErrNoKeys, "updates stay disabled until the maintainer publishes signing keys")
	}
	payload, err := env.payloadBytes()
	if err != nil {
		return nil, err
	}
	if !signedByAny(env, payload, p.Keys) {
		return nil, verr(ErrSignature, "")
	}
	m, err := ParseManifest(payload)
	if err != nil {
		return nil, err
	}
	if m.IssuedAt.After(p.Now.Add(ClockSkew)) {
		return nil, verr(ErrNotYetValid, "issued %s, now %s; check the system clock", m.IssuedAt.UTC().Format(time.RFC3339), p.Now.UTC().Format(time.RFC3339))
	}
	if !p.AllowExpired && !p.Now.Before(m.ExpiresAt) {
		return nil, verr(ErrExpired, "expired %s", m.ExpiresAt.UTC().Format(time.RFC3339))
	}
	if p.SchemaVersion != 0 && m.SchemaVersion != p.SchemaVersion {
		return nil, verr(ErrSchema, "data uses schema %d, this tool reads %d", m.SchemaVersion, p.SchemaVersion)
	}
	if m.MinToolVersion != "" {
		if tv, ok := ParseToolVersion(p.ToolVersion); ok {
			need, _ := ParseVersion(m.MinToolVersion)
			if tv.Compare(need) < 0 {
				return nil, verr(ErrToolTooOld, "needs tool %s or newer, this is %s", m.MinToolVersion, p.ToolVersion)
			}
		}
	}
	if p.CurrentVersion != "" {
		c, err := CompareVersions(m.Version, p.CurrentVersion)
		if err != nil {
			return nil, verr(ErrMalformed, "current version: %v", err)
		}
		switch {
		case c < 0:
			return nil, verr(ErrRollback, "manifest %s, in use %s", m.Version, p.CurrentVersion)
		case c == 0:
			return m, verr(ErrUpToDate, "version %s", m.Version)
		}
	}
	return m, nil
}

func signedByAny(env *Envelope, payload []byte, keys []ed25519.PublicKey) bool {
	return signedByAnyIn(signContext, env, payload, keys)
}

// signedByAnyIn checks the signatures against one signing context. Each kind of
// signed file has its own context, so a signature made for one kind is never
// valid for another.
func signedByAnyIn(context string, env *Envelope, payload []byte, keys []ed25519.PublicKey) bool {
	msg := append([]byte(context), payload...)
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil || len(sig) != ed25519.SignatureSize {
			continue
		}
		for _, k := range keys {
			if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, sig) {
				return true
			}
		}
	}
	return false
}

// Signer is a private key with a label for the envelope.
type Signer struct {
	Label string
	Key   ed25519.PrivateKey
}

// SignManifest validates m, then signs it with every signer and returns the
// envelope file bytes. Used by tools/bundle and by tests (keys made at test time).
func SignManifest(m Manifest, signers ...Signer) ([]byte, error) {
	if len(signers) == 0 {
		return nil, errors.New("at least one signer is required")
	}
	m.Format = ManifestFormat
	m.IssuedAt = m.IssuedAt.UTC().Truncate(time.Second)
	m.ExpiresAt = m.ExpiresAt.UTC().Truncate(time.Second)
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if _, err := ParseManifest(payload); err != nil {
		return nil, err
	}
	return SignPayload(payload, signers...)
}

// SignPayload signs payload bytes without validating them and returns the
// envelope. It exists so tests can sign malformed payloads and prove the
// verifier rejects them; production code uses SignManifest.
func SignPayload(payload []byte, signers ...Signer) ([]byte, error) {
	return signPayloadIn(signContext, payload, signers...)
}

func signPayloadIn(context string, payload []byte, signers ...Signer) ([]byte, error) {
	if len(signers) == 0 {
		return nil, errors.New("at least one signer is required")
	}
	msg := append([]byte(context), payload...)
	env := Envelope{Format: ManifestFormat, Payload: base64.StdEncoding.EncodeToString(payload)}
	for _, s := range signers {
		if len(s.Key) != ed25519.PrivateKeySize || !keyLabelRE.MatchString(s.Label) {
			return nil, fmt.Errorf("bad signer %q", s.Label)
		}
		env.Signatures = append(env.Signatures, Signature{Key: s.Label, Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(s.Key, msg))})
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ParsePublicKey reads a 32-byte Ed25519 public key written as hex.
func ParsePublicKey(h string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("a public key is 64 hexadecimal characters (32 bytes)")
	}
	return ed25519.PublicKey(b), nil
}
