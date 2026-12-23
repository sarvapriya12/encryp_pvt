// Package tui is the interactive front end: a small full-screen menu over the
// same scan and data commands the command line uses. It holds no scan logic.
package tui

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// EnvHome moves the app's own files (settings and history); used by tests and portable installs.
const EnvHome = "ENCRYP_HOME"

// historyKept bounds the history file so it cannot grow without end.
const historyKept = 500

// Run is one scan as the history keeps it.
type Run struct {
	ID         string    `json:"id"`
	Folder     string    `json:"folder"`         // a folder path, or owner/repo for a GitHub link
	Kind       string    `json:"kind,omitempty"` // "github" for a link scan
	Started    time.Time `json:"started"`
	DurationMS int64     `json:"duration_ms"`
	Status     string    `json:"status"` // done, cancelled or failed
	Error      string    `json:"error,omitempty"`
	Total      int       `json:"total"`    // every finding in the report
	Real       int       `json:"real"`     // calls and values
	Mentions   int       `json:"mentions"` // names written in code
	Leads      int       `json:"leads"`
	FilesRead  int       `json:"files_read"`
	JSONPath   string    `json:"json_path,omitempty"`
	TextPath   string    `json:"text_path,omitempty"`
	CSVPath    string    `json:"csv_path,omitempty"`
	MDPath     string    `json:"md_path,omitempty"`
}

// Settings are the few things the user can change.
type Settings struct {
	ReportDir string `json:"report_dir"`
	// NotifyOff turns off the desktop notification when a scan ends. It is
	// stored as "off" so that settings written before it existed keep it on.
	NotifyOff bool `json:"notify_off,omitempty"`
}

// Store keeps settings and history as two small JSON files in one directory.
type Store struct{ Dir string }

// DefaultDir is where the app keeps its own files.
func DefaultDir(getenv func(string) string) (string, error) {
	if d := getenv(EnvHome); d != "" {
		return d, nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "encryp"), nil
}

// DefaultReportDir is where reports go until the user picks another place.
func DefaultReportDir() string {
	if h, err := os.UserHomeDir(); err == nil {
		return filepath.Join(h, "Encrypp Reports")
	}
	return "Encrypp Reports"
}

func (s *Store) Settings() Settings {
	var v Settings
	_ = readJSON(filepath.Join(s.Dir, "settings.json"), &v)
	if v.ReportDir == "" {
		v.ReportDir = DefaultReportDir()
	}
	return v
}

func (s *Store) SaveSettings(v Settings) error {
	return writeJSON(filepath.Join(s.Dir, "settings.json"), v)
}

// History returns the runs, newest first. A damaged file reads as empty.
func (s *Store) History() []Run {
	var v []Run
	_ = readJSON(filepath.Join(s.Dir, "history.json"), &v)
	sort.SliceStable(v, func(i, j int) bool { return v[i].Started.After(v[j].Started) })
	return v
}

func (s *Store) Add(r Run) error {
	h := append([]Run{r}, s.History()...)
	if len(h) > historyKept {
		h = h[:historyKept]
	}
	return writeJSON(filepath.Join(s.Dir, "history.json"), h)
}

// Remove drops one run from the history. The report files stay where they are.
func (s *Store) Remove(id string) error {
	var keep []Run
	for _, r := range s.History() {
		if r.ID != id {
			keep = append(keep, r)
		}
	}
	return writeJSON(filepath.Join(s.Dir, "history.json"), keep)
}

func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// writeJSON replaces the file in one step, so a crash never leaves half a file.
func writeJSON(path string, v any) error {
	if path == "" {
		return errors.New("no path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
