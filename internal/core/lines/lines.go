// Package lines handles the line structure of source bytes: BOM removal, line
// splitting and offset-to-line lookup. Every reader shares it so line numbers
// agree across stages.
package lines

import (
	"bytes"
	"sort"
)

// bom is the UTF-8 byte order mark.
var bom = []byte{0xef, 0xbb, 0xbf}

// StripBOM removes a leading UTF-8 byte order mark.
func StripBOM(b []byte) (rest []byte, hadBOM bool) {
	if bytes.HasPrefix(b, bom) {
		return b[len(bom):], true
	}
	return b, false
}

// LineIndex maps byte offsets to 1-based line numbers for one file. Content is
// treated as bytes: invalid UTF-8 is fine. A line ends at "\n", "\r\n" or a lone
// "\r"; a UTF-8 BOM at the start is not part of line 1's text. A final line
// without a terminator counts, a trailing terminator does not start a new line.
// An empty file has zero lines.
//
// Offsets are always offsets into the original content passed to NewLineIndex
// (BOM included), so a reader can slice the same buffer with them.
type LineIndex struct {
	content []byte
	starts  []int // offset of the first byte of each line
	ends    []int // offset just past the last text byte of each line (before the terminator)
}

// NewLineIndex scans content once.
func NewLineIndex(content []byte) *LineIndex {
	li := &LineIndex{content: content}
	pos := 0
	if bytes.HasPrefix(content, bom) {
		pos = len(bom)
	}
	n := len(content)
	for pos < n {
		start := pos
		i := pos
		for i < n && content[i] != '\n' && content[i] != '\r' {
			i++
		}
		li.starts = append(li.starts, start)
		li.ends = append(li.ends, i)
		switch {
		case i >= n:
			pos = n
		case content[i] == '\r' && i+1 < n && content[i+1] == '\n':
			pos = i + 2
		default:
			pos = i + 1
		}
	}
	return li
}

// Count returns the number of lines.
func (li *LineIndex) Count() int { return len(li.starts) }

// Line returns the 1-based line containing byte offset off. Offsets inside the
// BOM belong to line 1; an offset in a line terminator belongs to the line it
// ends; offsets past the end belong to the last line. An empty file reports 1.
func (li *LineIndex) Line(off int) int {
	if len(li.starts) == 0 {
		return 1
	}
	// last line whose start <= off
	i := sort.Search(len(li.starts), func(i int) bool { return li.starts[i] > off })
	if i == 0 {
		return 1
	}
	return i
}

// Position returns the 1-based line and the 1-based byte column of off.
func (li *LineIndex) Position(off int) (line, col int) {
	line = li.Line(off)
	if len(li.starts) == 0 {
		return 1, 1
	}
	col = off - li.starts[line-1] + 1
	if col < 1 {
		col = 1
	}
	return line, col
}

// Text returns the bytes of line n (1-based) without its terminator, or nil
// when n is out of range. The slice aliases the original content.
func (li *LineIndex) Text(n int) []byte {
	if n < 1 || n > len(li.starts) {
		return nil
	}
	return li.content[li.starts[n-1]:li.ends[n-1]]
}

// Start returns the byte offset of the first byte of line n (1-based), or -1.
func (li *LineIndex) Start(n int) int {
	if n < 1 || n > len(li.starts) {
		return -1
	}
	return li.starts[n-1]
}

// SplitLines returns the text of every line without terminators, using the same
// rules as LineIndex. lines[i] is line i+1.
func SplitLines(content []byte) [][]byte {
	li := NewLineIndex(content)
	out := make([][]byte, li.Count())
	for i := range out {
		out[i] = li.Text(i + 1)
	}
	return out
}
