package tui

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type kind int

const (
	kChoose kind = iota // choose the folder being shown
	kUp                 // go up one level
	kDir                // open a folder (or a drive)
)

type item struct {
	label string
	kind  kind
	path  string // for kDir: the full path
}

// picker is a folder browser. It starts at the top: the list of drives on
// Windows (This PC), the root folder elsewhere. dir == "" means that top list.
type picker struct {
	dir     string
	rows    []string // names of the folders (or drives) shown
	cur     int
	top     int
	problem string
}

// newPicker opens the browser at start; an empty or missing start means the top.
func newPicker(start string) *picker {
	p := &picker{}
	if st, err := os.Stat(start); start == "" || err != nil || !st.IsDir() {
		start = ""
	}
	p.open(start)
	return p
}

func isWindows() bool { return runtime.GOOS == "windows" }

func (p *picker) open(dir string) {
	p.problem, p.rows, p.cur, p.top = "", nil, 0, 0
	if dir == "" && isWindows() {
		p.dir = ""
		for c := 'A'; c <= 'Z'; c++ {
			if _, err := os.Stat(string(c) + `:\`); err == nil {
				p.rows = append(p.rows, string(c)+`:\`)
			}
		}
		return
	}
	if dir == "" {
		dir = string(filepath.Separator)
	}
	p.dir = filepath.Clean(dir)
	ents, err := os.ReadDir(p.dir)
	if err != nil {
		p.problem = "cannot read this folder"
	}
	for _, e := range ents {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			p.rows = append(p.rows, e.Name())
		}
	}
	sort.Slice(p.rows, func(i, j int) bool { return strings.ToLower(p.rows[i]) < strings.ToLower(p.rows[j]) })
}

// atTop reports whether the whole top list is showing (nothing above it).
func (p *picker) atTop() bool {
	if isWindows() {
		return p.dir == ""
	}
	return filepath.Dir(p.dir) == p.dir
}

// items are the selectable lines, in order.
func (p *picker) items() []item {
	var out []item
	if p.dir != "" {
		out = append(out, item{label: "✓ Choose this folder", kind: kChoose})
	}
	if !p.atTop() {
		out = append(out, item{label: "..", kind: kUp})
	}
	for _, r := range p.rows {
		full := r
		if p.dir != "" {
			full = filepath.Join(p.dir, r)
		}
		label := r + "/"
		if p.dir == "" {
			label = r
		}
		out = append(out, item{label: label, kind: kDir, path: full})
	}
	return out
}

func (p *picker) count() int { return len(p.items()) }

// up goes one level up; from a drive's root it goes to the list of drives.
func (p *picker) up() {
	if p.atTop() {
		return
	}
	parent := filepath.Dir(p.dir)
	if parent == p.dir {
		parent = ""
	}
	prev := p.dir
	p.open(parent)
	for i, it := range p.items() { // leave the cursor on the folder we came from
		if it.kind == kDir && strings.EqualFold(strings.TrimRight(it.path, `\/`), strings.TrimRight(prev, `\/`)) {
			p.cur = i
			break
		}
	}
}

// chooseHere returns the folder being shown, if it can be chosen.
func (p *picker) chooseHere() (string, bool) { return p.dir, p.dir != "" }

// enter acts on the highlighted line. It returns the folder when the line
// is "choose this folder".
func (p *picker) enter() (chosen string, ok bool) {
	its := p.items()
	if p.cur < 0 || p.cur >= len(its) {
		return "", false
	}
	switch it := its[p.cur]; it.kind {
	case kChoose:
		return p.chooseHere()
	case kUp:
		p.up()
	case kDir:
		p.open(it.path)
	}
	return "", false
}

// opens reports whether the highlighted line is a folder to open (for the right-arrow key).
func (p *picker) opens() bool {
	its := p.items()
	return p.cur >= 0 && p.cur < len(its) && its[p.cur].kind == kDir
}
