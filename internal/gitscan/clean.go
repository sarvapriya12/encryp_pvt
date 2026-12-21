package gitscan

import (
	"os"
	"path/filepath"
	"time"
)

// CleanLeftovers removes clone folders that a crashed or killed run left
// behind. Only folders this package names, older than an hour (so a clone
// another running copy of the app is still using is left alone), are removed.
func CleanLeftovers(clonesDir string, now time.Time) {
	ents, err := os.ReadDir(clonesDir)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !jobNameRe.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || now.Sub(info.ModTime()) < leftoverAge {
			continue
		}
		_ = removeJob(clonesDir, filepath.Join(clonesDir, e.Name()))
	}
}
