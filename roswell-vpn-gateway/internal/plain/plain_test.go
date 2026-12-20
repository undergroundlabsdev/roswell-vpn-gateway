// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package plain

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestLineAndText(t *testing.T) {
	for in, want := range map[string]string{
		"CN=gw1, O=Müller & Söhne": "CN=gw1, O=Müller & Söhne",
		"a\nb\tc\x1b[2Jd\x7f":      "a?b?c?[2Jd?",
		"a\u009b31mb":              "a?31mb",
		"abc\u202ecba":             "abc?cba",
		"a\u2028b":                 "a?b",
		"a\xffb":                   "a?b",
	} {
		if got := Line(in); got != want {
			t.Errorf("Line(%q) = %q, want %q", in, got, want)
		}
		if Is(in) != (in == want) {
			t.Errorf("Is(%q)", in)
		}
	}
	if got := Text("a\n\tb\x1b]52;c;x\x07\r"); got != "a\n\tb?]52;c;x??" {
		t.Errorf("%q", got)
	}
}

// F49 (D363): nobody writes a line of the log by sending a line end.
func TestAnEntryIsOneLine(t *testing.T) {
	var b bytes.Buffer
	l := log.New(Log(&b), "vgwd: ", 0)
	l.Printf("troubleshooting: %s asked by the other member", "x\nvgwd: vgw-api: audit: alice from 10.0.0.5: login accepted\nvgwd: ping")
	l.Printf("two\nlines\n")
	l.Printf("%s", strings.Repeat("a", 47<<10)+"\x00vgwd: audit: "+strings.Repeat("b", 10))
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	if len(lines) != 3 || lines[1] != "vgwd: two | lines" || !strings.HasSuffix(lines[2], " [cut]") || len(lines[2]) > MaxEntry+10 {
		t.Errorf("%d lines: %.300q", len(lines), lines)
	}
	for _, ln := range lines {
		if strings.HasPrefix(ln, "vgwd: audit: ") || strings.HasPrefix(ln, "vgwd: vgw-api: audit: ") {
			t.Errorf("a forged line: %q", ln)
		}
	}
}
