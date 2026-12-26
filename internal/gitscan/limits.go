package gitscan

import "time"

// Limits of the link scan, in one place.
const (
	ownerMaxLen  = 39  // GitHub's longest account name
	repoMaxLen   = 100 // GitHub's longest repository name
	branchMaxLen = 200
	tokenMaxLen  = 255
	tokenMinLen  = 8

	// stderrKept bounds what is kept of a git process's error output.
	stderrKept = 16 << 10
	// stdoutKept bounds what is kept of a git process's normal output.
	stdoutKept = 1 << 20

	// maxCloneBytes is the most a clone may take on disk before it is stopped.
	maxCloneBytes = 512 << 20
	// leftoverAge is how old an unfinished clone folder must be before start-up removes it.
	leftoverAge = time.Hour

	removeTries = 6
)

const (
	checkTimeout   = 30 * time.Second
	cloneTimeout   = 15 * time.Minute
	helperTimeout  = 15 * time.Second
	sizePollEvery  = 2 * time.Second
	removeWait     = 250 * time.Millisecond
	killGrace      = 3 * time.Second
	minGitMajor    = 2
	minGitMinor    = 31 // GIT_CONFIG_COUNT, used to pass a token without argv or files
	jobNameBytes   = 8
	cloneFolderLen = 2 * jobNameBytes
)
