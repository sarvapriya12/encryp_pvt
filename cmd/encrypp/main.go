// Command encrypp opens the interactive Encrypp application. The scanner itself
// and the command-line interface are the encrypp-inv command.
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
		fmt.Fprintln(os.Stderr, "Encrypp needs an interactive terminal. For scripts and CI use: encrypp-inv scan <folder>")
		os.Exit(2)
	}
	dir, err := tui.DefaultDir(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Encrypp cannot find a place to keep its settings:", err)
		os.Exit(3)
	}
	m := tui.New(tui.CLI{Version: version, Dir: dir}, &tui.Store{Dir: dir}, nil)
	if _, err := tea.NewProgram(m, tea.WithAltScreen()).Run(); err != nil {
		fmt.Fprintln(os.Stderr, "Encrypp stopped:", err)
		os.Exit(3)
	}
}
