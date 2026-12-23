//go:build !windows && !darwin

package notify

import (
	"context"
	"os/exec"
)

func (system) Notify(ctx context.Context, title, body string) error {
	path, err := exec.LookPath("notify-send")
	if err != nil {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, helperTimeout)
	defer cancel()
	title, body = Clean(title, titleRunes), Clean(body, bodyRunes)
	return run(ctx, exec.CommandContext(ctx, path, "--app-name=Encrypp", "--", title, body), title, body)
}
