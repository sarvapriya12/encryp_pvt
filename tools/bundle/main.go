// Command bundle builds and signs the knowledge data bundle. It is a
// maintainer tool, not part of the shipped binary. Run it on the machine that
// holds the signing key; the key file is given by path and is never read from
// or written into the repository by default.
//
//	go run ./tools/bundle build -data data/knowledge -out dist -version 2026.12.1 -key /secure/path/primary.pem
//
// See docs/DISTRIBUTION.md for the key ceremony.
package main

import (
	"os"

	"encrypinv/internal/datasync/bundletool"
)

func main() {
	os.Exit(bundletool.Run(os.Args[1:], os.Stdout, os.Stderr, nil))
}
