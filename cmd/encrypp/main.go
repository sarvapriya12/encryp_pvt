// Command encrypp opens the interactive Encrypp application. The scanner itself
// and the command-line interface are the encrypp-inv command.
package main

import (
	"context"
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"

	"encrypinv/internal/notify"
	"encrypinv/internal/selfupdate"
	"encrypinv/internal/tui"
	"encrypinv/internal/utils"
)

// version is stamped at build time: -ldflags "-X main.version=1.2.3".
var version = ""

func main() {
	// Where this program lives, found before anything is replaced: Windows
	// reports a renamed program under its new name.
	exe, _ := os.Executable()
	selfupdate.EnsureAliases(exe, version) // the short name, when an update from an older app did not make it
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--version", "-v":
			fmt.Println("encrypp", orDev(version))
			return
		case "--update":
			os.Exit(updateNow())
		}
	}
	if !utils.IsTerminal(os.Stdin) || !utils.IsTerminal(os.Stdout) {
		fmt.Fprintln(os.Stderr, "Encrypp needs an interactive terminal. For scripts and CI use: encrypp-inv scan <folder>")
		os.Exit(2)
	}
	dir, err := tui.DefaultDir(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Encrypp cannot find a place to keep its settings:", err)
		os.Exit(3)
	}
	restore := tui.PaintCanvas(os.Stdout, os.Getenv)
	m := tui.New(tui.CLI{Version: version, Dir: dir}, &tui.Store{Dir: dir}, nil)
	m.SetNotifier(notify.System())
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithReportFocus())
	done := make(chan struct{})
	go tui.WatchSize(p.Send, tui.FileSize(os.Stdout), tui.SizeEvery, done)
	go tui.WatchFocus(p.Send, utils.WindowFocused, tui.FocusEvery, done)
	final, err := p.Run()
	close(done)
	restore()
	if fm, ok := final.(*tui.Model); ok && err == nil && fm.Restart() && exe != "" {
		// An update was installed: start the new version in this terminal.
		if rerr := utils.Relaunch(exe, os.Args[1:]); rerr != nil {
			fmt.Fprintln(os.Stderr, "Encrypp was updated. Start it again to use the new version.", rerr)
		}
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Encrypp stopped:", err)
		os.Exit(3)
	}
}

func orDev(v string) string {
	if v == "" {
		return "dev"
	}
	return v
}

// updateNow is "encrypp --update": check for a newer version and install it
// without the screen, for scripts and for people who prefer the command line.
func updateNow() int {
	u, err := selfupdate.New(os.Getenv, version)
	switch {
	case err != nil:
		fmt.Fprintln(os.Stderr, "Encrypp cannot check for updates:", err)
		return 3
	case u == nil:
		fmt.Println("Updating is off: this is a development build, or ENCRYP_NO_UPDATE_CHECK is set.")
		return 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), selfupdate.DownloadBudget)
	defer cancel()
	u.CleanLeftovers() // what an earlier update moved aside
	rel, err := u.Check(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Encrypp cannot check for updates:", err)
		return 3
	}
	if rel == nil {
		fmt.Println("Encrypp", orDev(version), "is up to date.")
		return 0
	}
	fmt.Printf("Updating Encrypp %s to %s ...\n", orDev(version), rel.Version)
	if err := u.Apply(ctx, rel, nil); err != nil {
		fmt.Fprintln(os.Stderr, "The update failed and nothing was changed:", err)
		return 3
	}
	fmt.Println("Updated to", rel.Version+".")
	return 0
}
