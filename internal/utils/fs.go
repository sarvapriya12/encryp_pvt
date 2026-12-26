package utils

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// RelSlash returns path relative to root with forward slashes on every OS.
// All paths in reports use this form so output is identical on Windows, Linux
// and macOS. It fails if path is outside root.
func RelSlash(root, path string) (string, error) {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return "", err
	}
	rel = filepath.ToSlash(rel)
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return "", fmt.Errorf("%s is outside %s", path, root)
	}
	return rel, nil
}

// IsBinary applies git's heuristic: a NUL byte in the first 8 KiB.
func IsBinary(content []byte) bool {
	if len(content) > binarySniffBytes {
		content = content[:binarySniffBytes]
	}
	return bytes.IndexByte(content, 0) >= 0
}

// ReadCapped reads a regular file of at most max bytes. A negative max means
// no size limit. A larger file returns (nil, true, nil).
func ReadCapped(path string, max int64) (content []byte, tooLarge bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !info.Mode().IsRegular() {
		return nil, false, fmt.Errorf("not a regular file")
	}
	if max >= 0 && info.Size() > max {
		return nil, true, nil
	}
	if max < 0 {
		content, err = io.ReadAll(f)
	} else {
		content, err = io.ReadAll(io.LimitReader(f, max))
	}
	return content, false, err
}
