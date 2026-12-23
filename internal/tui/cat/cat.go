// Package cat draws the solid-block typing cat of the scan screen.
//
// It is a port of the approved asset encrypp-cat.py (block mode): the same
// packed frames (frames.go, unchanged), the same summed-area raster, the same
// threshold and the same frame order. The tests compare its output byte for
// byte with hashes made by the original script.
package cat

import (
	"bytes"
	"compress/zlib"
	"io"
	"math"
	"strings"
	"sync"
)

// The size of the source art, in pixels.
const (
	Width  = 636
	Height = 327
)

// FPS is the approved frame rate.
const FPS = 11.7

// Sequence is the order the twelve poses are shown in (26 frames).
var Sequence = [...]int{0, 1, 2, 3, 2, 4, 5, 6, 5, 1, 2, 3, 4, 6, 5, 7, 8, 10, 11, 3, 4, 6, 9, 7, 8, 0}

// ink is the coverage a cell needs to count as filled.
const ink = .27

const b85 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz!#$%&()*+-;<=>?@^_`{|}~"

// decode85 is Python's base64.b85decode.
func decode85(s string) []byte {
	var table [256]int
	for i := range table {
		table[i] = -1
	}
	for i := 0; i < len(b85); i++ {
		table[b85[i]] = i
	}
	pad := (5 - len(s)%5) % 5
	s += strings.Repeat("~", pad)
	out := make([]byte, 0, len(s)/5*4)
	for i := 0; i < len(s); i += 5 {
		var v uint32
		for j := 0; j < 5; j++ {
			v = v*85 + uint32(table[s[i+j]])
		}
		out = append(out, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}
	return out[:len(out)-pad]
}

// area is a summed-area table of one source frame: area[y][x] counts the
// filled pixels above and to the left of (x, y).
type area [][]int32

var (
	areaOnce [len(packed)]sync.Once
	areas    [len(packed)]area
)

func bitmap(index int) area {
	areaOnce[index].Do(func() {
		zr, err := zlib.NewReader(bytes.NewReader(decode85(packed[index])))
		if err != nil {
			panic("cat: bad packed frame: " + err.Error())
		}
		raw, err := io.ReadAll(zr)
		if err != nil {
			panic("cat: bad packed frame: " + err.Error())
		}
		stride := (Width + 7) / 8
		a := make(area, Height+1)
		a[0] = make([]int32, Width+1)
		for y := 0; y < Height; y++ {
			row := make([]int32, Width+1)
			prev := a[y]
			var run int32
			for x := 0; x < Width; x++ {
				run += int32(raw[y*stride+x/8]>>(7-x%8)) & 1
				row[x+1] = prev[x+1] + run
			}
			a[y+1] = row
		}
		areas[index] = a
	})
	return areas[index]
}

// raster area-averages the art into an outW x outH grid of coverages.
func raster(index, outW, outH int) [][]float64 {
	a := bitmap(index)
	res := make([][]float64, outH)
	for y := 0; y < outH; y++ {
		y0 := (y * Height) / outH
		y1 := min(Height, max(y0+1, ((y+1)*Height+outH-1)/outH))
		row := make([]float64, outW)
		for x := 0; x < outW; x++ {
			x0 := (x * Width) / outW
			x1 := min(Width, max(x0+1, ((x+1)*Width+outW-1)/outW))
			n := a[y1][x1] - a[y0][x1] - a[y1][x0] + a[y0][x0]
			row[x] = float64(n) / float64((x1-x0)*(y1-y0))
		}
		res[y] = row
	}
	return res
}

// Rows is the height in text rows of a frame that is columns wide.
func Rows(columns int) int {
	// Python: max(1, round(columns * HEIGHT / WIDTH / 2)); round() is half to even.
	return max(1, int(math.RoundToEven(float64(columns)*Height/Width/2)))
}

// Frame returns pose index (0 to 11) as plain text, columns wide, with rows
// joined by "\n" and no trailing newline.
func Frame(index, columns int) string {
	rows := Rows(columns)
	dots := raster(index, columns, rows*2)
	cells := [...]rune{' ', '▀', '▄', '█'}
	var b strings.Builder
	for r := 0; r < rows; r++ {
		if r > 0 {
			b.WriteByte('\n')
		}
		for c := 0; c < columns; c++ {
			i := 0
			if dots[2*r][c] >= ink {
				i++
			}
			if dots[2*r+1][c] >= ink {
				i += 2
			}
			b.WriteRune(cells[i])
		}
	}
	return b.String()
}

// Poses is how many different poses there are.
func Poses() int { return len(packed) }

var cache sync.Map // columns -> []string

// Frames returns the whole sequence (26 frames) for the given width. They are
// made once per width and then reused.
func Frames(columns int) []string {
	if v, ok := cache.Load(columns); ok {
		return v.([]string)
	}
	unique := make([]string, len(packed))
	for i := range unique {
		unique[i] = Frame(i, columns)
	}
	seq := make([]string, len(Sequence))
	for i, p := range Sequence {
		seq[i] = unique[p]
	}
	cache.Store(columns, seq)
	return seq
}

// FitColumns is the widest frame, in columns, that is at most maxCols wide and
// at most maxRows tall (the asset's own width-adaptive rule). It is 0 when
// nothing sensible fits.
func FitColumns(maxCols, maxRows int) int {
	cols := min(maxCols, int(math.Floor(float64(maxRows)*2*Width/Height)))
	for cols > 0 && Rows(cols) > maxRows {
		cols--
	}
	return cols
}
