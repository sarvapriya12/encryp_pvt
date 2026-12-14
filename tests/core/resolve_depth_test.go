package core_test

import (
	"fmt"
	"strings"
	"testing"
)

func TestWrapperEightHopLimitAndCycle(t *testing.T) {
	t.Parallel()
	lines := []string{"import hashlib", "", "def base(name, data):", "    return hashlib.new(name, data)", ""}
	prev := "base"
	for i := 1; i <= 8; i++ {
		name := fmt.Sprintf("w%d", i)
		lines = append(lines, fmt.Sprintf("def %s(name, data):", name), fmt.Sprintf("    return %s(name, data)", prev), "")
		prev = name
	}
	lines = append(lines, "def run():")
	eightLine := len(lines) + 1
	lines = append(lines, "    w7('md5', b'x')")
	nineLine := len(lines) + 1
	lines = append(lines, "    w8('sha1', b'x')", "")
	lines = append(lines, "def cycle1(name, data):", "    return cycle2(name, data)", "", "def cycle2(name, data):", "    return cycle1(name, data)", "", "def unused():", "    return cycle1('md5', b'x')")
	dir := resolveTree(t, map[string]string{"chain.py": strings.Join(lines, "\n") + "\n"})
	fs, _ := suppressFindings(t, dir, "--no-signals")
	var eight, nine []string
	for _, f := range fs {
		if f.Line == eightLine {
			eight = append(eight, f.Algorithm+":"+f.Status)
		}
		if f.Line == nineLine {
			nine = append(nine, f.Rule+":"+f.Status)
		}
		if f.Function == "unused" && f.Algorithm != "" {
			t.Errorf("cycle produced algorithm: %+v", f)
		}
	}
	if !strings.Contains(strings.Join(eight, ","), "MD5:resolved") {
		t.Errorf("eight-hop call unresolved: %v", eight)
	}
	if !strings.Contains(strings.Join(nine, ","), "resolve-wrapper-depth:unknown") {
		t.Errorf("nine-hop call was not marked unknown: %v", nine)
	}
}
