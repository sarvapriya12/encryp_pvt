//go:build windows

package utils

import (
	"syscall"
	"unsafe"
)

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procConsoleWindow    = kernel32.NewProc("GetConsoleWindow")
	procForeground       = user32.NewProc("GetForegroundWindow")
	procAncestor         = user32.NewProc("GetAncestor")
	procWindowClassNameW = user32.NewProc("GetClassNameW")
)

const (
	gaRootOwner  = 3
	classNameLen = 64
)

// WindowFocused says whether the window this program runs in is the one the
// user is working in. known is false when that cannot be told (no console
// window, or a terminal embedded in another program); callers then rely on
// the terminal's own focus reports.
//
// A classic console window is the console itself. Windows Terminal (and any
// other ConPTY host) gives the program a hidden stand-in window that is owned by
// the real terminal window; the owner is what has the focus.
func WindowFocused() (focused, known bool) {
	h, _, _ := procConsoleWindow.Call()
	if h == 0 {
		return false, false
	}
	root, _, _ := procAncestor.Call(h, gaRootOwner)
	if root == 0 {
		root = h
	}
	if root == h && className(h) == "PseudoConsoleWindow" {
		return false, false // a stand-in with no owner: nothing to compare with
	}
	fg, _, _ := procForeground.Call()
	return fg == root, true
}

func className(h uintptr) string {
	buf := make([]uint16, classNameLen)
	n, _, _ := procWindowClassNameW.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:n])
}
