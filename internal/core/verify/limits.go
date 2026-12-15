package verify

import "time"

// Limits that keep a hostile evidence directory from costing memory or time.
const (
	// MaxEvidenceBytes is the largest evidence file that is read.
	MaxEvidenceBytes = 4 << 20
	// MaxEvidenceFiles is the most *.json files LoadDir looks at.
	MaxEvidenceFiles = 5000
	// maxClaimBytes bounds the scope text; a longer claim is rejected, not cut.
	maxClaimBytes = 256
	// maxFileHashes bounds target.file_hashes.
	maxFileHashes = 512
	// maxClipBytes bounds the length of an untrusted value in error messages.
	maxClipBytes = 60
)

// Defaults for External.
const (
	// DefaultExternalTimeout bounds how long an external proof-engine run may take.
	DefaultExternalTimeout = 5 * time.Minute
	// DefaultExternalMaxOutput caps stdout/stderr captured from an external proof run.
	DefaultExternalMaxOutput = 1 << 20
	// externalWaitDelay bounds how long exec.Cmd waits for I/O pipes to close after cancel.
	externalWaitDelay = 2 * time.Second
)
