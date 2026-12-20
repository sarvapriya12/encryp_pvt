// Command encryp opens the interactive Encryp application. The scanner itself
// and the command-line interface are the encryp-inv command.
package main

import (
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/tui"
	"encrypinv/internal/utils"
)

// version is stamped at build time: -ldflags "-X main.version=1.2.3".
var version = ""

func main() {
	if !utils.IsTerminal(os.Stdin) || !utils.IsTerminal(os.Stdout) {
		fmt.Fprintln(os.Stderr, "Encryp needs an interactive terminal. For scripts and CI use: encryp-inv scan <folder>")
		os.Exit(2)
	}
	dir, err := tui.DefaultDir(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Encryp cannot find a place to keep its settings:", err)
		os.Exit(3)
	}
	m := tui.New(tui.CLI{Version: version}, &tui.Store{Dir: dir}, nil)
	if _, err := tea.NewProgram(m, tea.WithAltScreen()).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "Encryp stopped:", err)
		os.Exit(3)
	}
}
