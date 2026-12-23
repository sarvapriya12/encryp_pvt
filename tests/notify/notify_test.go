package notify_test

import (
	"strings"
	"testing"

	"encrypinv/internal/notify"
)

func TestCleanKeepsControlCharactersAndLongTextOutOfANotification(t *testing.T) {
	t.Parallel()
	if got := notify.Clean("scan\x1b[31m done\r\nnow\x00", 200); strings.ContainsAny(got, "\x1b\r\n\x00") || !strings.Contains(got, "scan") {
		t.Errorf("Clean = %q", got)
	}
	if got := notify.Clean("a\u202eb\u200bc", 200); strings.ContainsAny(got, "\u202e\u200b") {
		t.Errorf("format characters kept: %q", got)
	}
	long := strings.Repeat("é", 500)
	if got := notify.Clean(long, 10); len([]rune(got)) != 10 || !strings.HasSuffix(got, "…") {
		t.Errorf("not cut to 10 characters: %q", got)
	}
	if got := notify.Clean("  many   spaces  ", 50); got != "many spaces" {
		t.Errorf("Clean = %q", got)
	}
}
