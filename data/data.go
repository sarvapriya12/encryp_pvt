// Package data embeds the knowledge data. Adding or changing knowledge means
// editing the JSON files under knowledge/; no code changes.
package data

import (
	"embed"
	"io/fs"
)

//go:embed knowledge
var embedded embed.FS

// Knowledge returns the knowledge data files compiled into the binary.
func Knowledge() fs.FS {
	sub, err := fs.Sub(embedded, "knowledge")
	if err != nil {
		panic(err)
	}
	return sub
}
