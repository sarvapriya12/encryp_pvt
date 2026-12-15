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

const (
	// maxVersionParts caps the number of dot-separated components in a data version.
	maxVersionParts = 4
	// maxVersionDigit caps digits per version component, so a component always fits an int.
	maxVersionDigit = 9
)
