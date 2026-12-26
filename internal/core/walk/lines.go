package walk

import "encrypinv/internal/core/lines"

// The line helpers moved to internal/core/lines so that readers do not depend
// on the file walker. These aliases keep the old names working.

// LineIndex maps byte offsets to 1-based line numbers; see lines.LineIndex.
type LineIndex = lines.LineIndex

// NewLineIndex scans content once; see lines.NewLineIndex.
func NewLineIndex(content []byte) *LineIndex { return lines.NewLineIndex(content) }

// StripBOM removes a leading UTF-8 byte order mark; see lines.StripBOM.
func StripBOM(b []byte) (rest []byte, hadBOM bool) { return lines.StripBOM(b) }

// SplitLines splits content into lines; see lines.SplitLines.
func SplitLines(content []byte) [][]byte { return lines.SplitLines(content) }
