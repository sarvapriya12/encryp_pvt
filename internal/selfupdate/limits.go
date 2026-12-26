package selfupdate

import "time"

const (
	// MaxArchiveBytes caps one app download (the archive of a release).
	MaxArchiveBytes = 128 << 20
	// MaxProgramBytes caps one program unpacked from that archive.
	MaxProgramBytes = 128 << 20
	// CheckBudget bounds the start-up question "is there a newer version".
	CheckBudget = 4 * time.Second
	// DownloadBudget bounds downloading one archive on a slow line.
	DownloadBudget = 10 * time.Minute
	// maxAssets is how many archives one release may list.
	maxAssets = 32
	// maxPrograms is how many programs one archive may carry.
	maxPrograms = 16
)
