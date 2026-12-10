// Package utils holds small shared helpers: logging, terminal detection and
// file helpers. Nothing here knows about cryptography or about commands.
package utils

import (
	"io"
	"log/slog"
)

// NewLogger returns a logger that writes to w (always stderr in the CLI, so
// stdout stays clean for reports). Levels: quiet shows errors only, the default
// shows warnings and above, verbose adds info and debug.
func NewLogger(w io.Writer, verbose, quiet bool) *slog.Logger {
	level := slog.LevelWarn
	switch {
	case quiet:
		level = slog.LevelError
	case verbose:
		level = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))
}
