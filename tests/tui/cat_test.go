package tui_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"

	"encrypinv/internal/tui/cat"
)

// The golden file holds, for several widths and every pose, the SHA-256 and
// row count of the frame the original asset (encrypp-cat.py, block mode) draws.
func TestCatFramesMatchTheOriginalAssetByteForByte(t *testing.T) {
	b, err := os.ReadFile("testdata/cat_frames.sha256")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[int]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 {
			t.Fatalf("bad golden line %q", line)
		}
		cols, _ := strconv.Atoi(f[0])
		pose, _ := strconv.Atoi(f[1])
		rows, _ := strconv.Atoi(f[3])
		got := cat.Frame(pose, cols)
		sum := sha256.Sum256([]byte(got))
		if hex.EncodeToString(sum[:]) != f[2] {
			t.Errorf("pose %d at %d columns differs from the original asset", pose, cols)
		}
		if n := strings.Count(got, "\n") + 1; n != rows || cat.Rows(cols) != rows {
			t.Errorf("pose %d at %d columns has %d rows, want %d", pose, cols, n, rows)
		}
		seen[cols]++
	}
	for _, cols := range []int{52, 80, 120} {
		if seen[cols] != cat.Poses() {
			t.Errorf("golden file lacks some of the %d poses at %d columns", cat.Poses(), cols)
		}
	}
}

func TestCatSequenceIsTheApprovedOne(t *testing.T) {
	want := []int{0, 1, 2, 3, 2, 4, 5, 6, 5, 1, 2, 3, 4, 6, 5, 7, 8, 10, 11, 3, 4, 6, 9, 7, 8, 0}
	if len(cat.Sequence) != 26 || cat.Poses() != 12 {
		t.Fatalf("sequence has %d frames and %d poses; want 26 and 12", len(cat.Sequence), cat.Poses())
	}
	for i, p := range want {
		if cat.Sequence[i] != p {
			t.Fatalf("sequence[%d] = %d, want %d", i, cat.Sequence[i], p)
		}
	}
	fr := cat.Frames(52)
	if len(fr) != 26 || fr[0] != cat.Frame(0, 52) || fr[17] != cat.Frame(10, 52) {
		t.Error("Frames does not follow the sequence")
	}
	if cat.FPS != 11.7 {
		t.Errorf("fps = %v, want 11.7", cat.FPS)
	}
}

func TestCatFitsTheSpaceItIsGiven(t *testing.T) {
	for _, c := range []struct{ w, h int }{{120, 29}, {80, 21}, {52, 13}, {200, 40}, {30, 8}} {
		cols := cat.FitColumns(c.w, c.h)
		if cols == 0 || cols > c.w || cat.Rows(cols) > c.h {
			t.Errorf("FitColumns(%d, %d) = %d (%d rows)", c.w, c.h, cols, cat.Rows(cols))
		}
	}
	if cat.FitColumns(10, 2) > 10 {
		t.Error("too wide")
	}
}
