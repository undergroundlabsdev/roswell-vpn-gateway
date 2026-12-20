// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package plain makes text from outside (a name in a certificate, what the
// other member of a cluster says, what was typed at the login page) safe to
// write into a log or to a terminal (D363): control characters, which end a
// line or drive a terminal, and the marks that turn the direction of
// writing around, become question marks.
package plain

import (
	"io"
	"strings"
	"unicode"
)

func odd(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || r == '\u200e' || r == '\u200f' || r >= '\u202a' && r <= '\u202e' || r >= '\u2066' && r <= '\u2069'
}

// Line is s as part of one line.
func Line(s string) string { return clean(s, "") }

// Text is s as text of several lines: line ends and tabs stay.
func Text(s string) string { return clean(s, "\n\t") }

// Is reports whether s is plain as it is, as part of one line.
func Is(s string) bool { return Line(s) == s }

func clean(s, keep string) string {
	s = strings.ToValidUTF8(s, "?")
	return strings.Map(func(r rune) rune {
		if odd(r) && !strings.ContainsRune(keep, r) {
			return '?'
		}
		return r
	}, s)
}

// MaxEntry is how much of one entry of the log is written: well below the
// 48 KiB at which the journal begins an entry of its own.
const MaxEntry = 16 << 10

// Log is a writer for package log, which writes each entry with one call.
// An entry stays one line whatever was put into it, so that nobody outside
// can write a line of the log, such as one of the audit record, by sending
// a line end. An entry that has several lines of its own has them after
// one another, with " | " between them.
func Log(w io.Writer) io.Writer { return entries{w} }

type entries struct{ w io.Writer }

func (e entries) Write(p []byte) (int, error) {
	s := strings.TrimRight(string(p), "\n")
	if len(s) > MaxEntry {
		s = s[:MaxEntry] + " [cut]"
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", " | ")
	if _, err := io.WriteString(e.w, Line(strings.ReplaceAll(s, "\t", " "))+"\n"); err != nil {
		return 0, err
	}
	return len(p), nil
}
