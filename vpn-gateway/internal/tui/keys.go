// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package tui is the small text interface of the setup wizard (D305): keys
// read from a terminal in raw mode, a screen of lines drawn whole, and a
// form of fields, choices, lists and buttons. It is written on
// golang.org/x/term alone, which the product uses already, so the program
// that runs as root on the console brings no library of its own. It works
// on the Linux console and on any terminal that speaks the common ANSI
// sequences, needs no mouse, and never uses colour as the only sign (D21):
// the field that has the focus is marked with ">" and brackets as well.
package tui

import "unicode/utf8"

// KeyKind says which key was pressed.
type KeyKind int

// The keys the wizard knows.
const (
	KeyRune KeyKind = iota
	KeyEnter
	KeyTab
	KeyBacktab
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyHome
	KeyEnd
	KeyPgUp
	KeyPgDn
	KeyBackspace
	KeyDelete
	KeyEsc
	// KeyRedraw is Ctrl+L: draw the screen again, as after a message of
	// the kernel has written over it.
	KeyRedraw
	// KeyTick is not a key: it is sent once a second to screens that show
	// a countdown or work in progress.
	KeyTick
)

// Key is one key press.
type Key struct {
	Kind KeyKind
	Rune rune // for KeyRune
}

// csi maps the final byte of "ESC [ x" and "ESC O x" to a key.
var csi = map[byte]KeyKind{
	'A': KeyUp, 'B': KeyDown, 'C': KeyRight, 'D': KeyLeft,
	'H': KeyHome, 'F': KeyEnd, 'Z': KeyBacktab,
}

// tilde maps the number of "ESC [ n ~" to a key.
var tilde = map[string]KeyKind{
	"1": KeyHome, "7": KeyHome, "4": KeyEnd, "8": KeyEnd,
	"3": KeyDelete, "5": KeyPgUp, "6": KeyPgDn,
}

// Parse turns what the terminal sent into keys. An escape sequence that is
// not complete yet is returned as rest, to be parsed with what follows; a
// lone ESC at the end is rest as well, and the reader decides after a
// moment that it was the Esc key. Unknown sequences are dropped.
func Parse(b []byte) (keys []Key, rest []byte) {
	for len(b) > 0 {
		c := b[0]
		switch {
		case c == 0x1b:
			if len(b) == 1 {
				return keys, b
			}
			if b[1] != '[' && b[1] != 'O' {
				// Alt and a key, or Esc typed twice: an Esc, and the rest
				// read again.
				keys = append(keys, Key{Kind: KeyEsc})
				b = b[1:]
				continue
			}
			// ESC [ params final, where final is in 0x40..0x7e.
			i := 2
			for i < len(b) && (b[i] < 0x40 || b[i] > 0x7e) {
				i++
			}
			if i >= len(b) {
				return keys, b
			}
			params, final := string(b[2:i]), b[i]
			b = b[i+1:]
			if final == '~' {
				if k, ok := tilde[params]; ok {
					keys = append(keys, Key{Kind: k})
				}
				continue
			}
			if k, ok := csi[final]; ok {
				keys = append(keys, Key{Kind: k})
			}
		case c == '\r' || c == '\n':
			keys = append(keys, Key{Kind: KeyEnter})
			b = b[1:]
			// A terminal that sends CR LF for Enter gives one key.
			if c == '\r' && len(b) > 0 && b[0] == '\n' {
				b = b[1:]
			}
		case c == '\t':
			keys = append(keys, Key{Kind: KeyTab})
			b = b[1:]
		case c == 0x7f || c == 0x08:
			keys = append(keys, Key{Kind: KeyBackspace})
			b = b[1:]
		case c == 0x0c:
			keys = append(keys, Key{Kind: KeyRedraw})
			b = b[1:]
		case c < 0x20:
			// Other control keys, Ctrl+C among them, do nothing: the
			// wizard is left with Esc, not by accident.
			b = b[1:]
		default:
			if !utf8.FullRune(b) {
				return keys, b
			}
			r, n := utf8.DecodeRune(b)
			b = b[n:]
			if r != utf8.RuneError {
				keys = append(keys, Key{Kind: KeyRune, Rune: r})
			}
		}
	}
	return keys, nil
}
