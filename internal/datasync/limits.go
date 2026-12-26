package datasync

import "time"

// MaxBundleFiles caps the number of files allowed inside a data bundle.
const MaxBundleFiles = 256

const (
	// maxRedirects caps HTTP redirect hops followed when fetching data updates.
	maxRedirects = 5
	// DefaultBudget bounds one fetch request including reading the reply.
	DefaultBudget = 60 * time.Second
	// responseHeaderTimeout bounds how long the HTTP transport waits for response headers.
	responseHeaderTimeout = 15 * time.Second
)

// MaxSummaryRunes caps the human summary shown in notices.
const MaxSummaryRunes = 500

// DefaultNoticeTimeout bounds how long the background update notice check may take.
const DefaultNoticeTimeout = 2 * time.Second

// DefaultSnoozeDuration is how long "Remind me later" snoozes the update prompt.
const DefaultSnoozeDuration = 24 * time.Hour

// maxChoiceAnswerBytes bounds the input line read from stdin for an update choice prompt.
const maxChoiceAnswerBytes = 256

const (
	// maxVersionParts caps the number of dot-separated components in a data version.
	maxVersionParts = 4
	// maxVersionDigit caps digits per version component, so a component always fits an int.
	maxVersionDigit = 9
)

const (
	// MaxDownloadBytes caps one large signed download (an app archive).
	MaxDownloadBytes = 128 << 20
	// DownloadBudget bounds downloading one large file on a slow line.
	DownloadBudget = 10 * time.Minute
	// downloadChunk is how much is read between two progress reports.
	downloadChunk = 64 << 10
)
