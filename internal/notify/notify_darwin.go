//go:build darwin

package notify

import (
	"context"
	"os/exec"
)

const script = `display notification (system attribute "ENCRYPP_NOTIFY_BODY") with title (system attribute "ENCRYPP_NOTIFY_TITLE")`

func (system) Notify(ctx context.Context, title, body string) error {
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	return run(ctx, exec.CommandContext(ctx, "osascript", "-e", script), Clean(title, titleRunes), Clean(body, bodyRunes))
}
