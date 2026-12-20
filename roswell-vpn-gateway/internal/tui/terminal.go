// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package tui

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/term"
)

// Style of a piece of text. The Linux console shows bold and reverse;
// nothing is said by them alone.
type Style uint16

// Styles, which may be combined.
const (
	Plain   Style = 0
	Bold    Style = 1
	Reverse Style = 2
)

// Colours, in bits 4 to 6 of a style, combined with the styles above.
// They decorate; nothing is said by colour alone (D21).
const (
	Red     Style = 1 << 4
	Green   Style = 2 << 4
	Yellow  Style = 3 << 4
	Blue    Style = 4 << 4
	Magenta Style = 5 << 4
	Cyan    Style = 6 << 4
	White   Style = 7 << 4
)

// Background makes a colour above the background colour of a style, in
// bits 7 to 9: with the upper half block it puts two pixels in one cell.
func Background(c Style) Style { return (c >> 4 & 7) << 7 }

// Seg is a piece of a line in one style.
type Seg struct {
	Text  string
	Style Style
}

// Line is one line of the screen.
type Line []Seg

// Text makes a line of one piece.
func Text(s string, st Style) Line { return Line{{s, st}} }

// Width is the line's length in cells: one per character, as for the
// text the wizard writes.
func (l Line) Width() int {
	n := 0
	for _, s := range l {
		n += utf8.RuneCountInString(s.Text)
	}
	return n
}

// String is the line without its styles.
func (l Line) String() string {
	var b strings.Builder
	for _, s := range l {
		b.WriteString(s.Text)
	}
	return b.String()
}

// Screen is what is drawn: its lines, and where the cursor stands when it
// is shown (in a text field).
type Screen struct {
	Lines      []Line
	ShowCursor bool
	CursorRow  int
	CursorCol  int
}

// String is the screen without styles, for tests.
func (s *Screen) String() string {
	var out []string
	for _, l := range s.Lines {
		out = append(out, strings.TrimRight(l.String(), " "))
	}
	return strings.Join(out, "\n")
}

// Terminal is the terminal the wizard runs on, in raw mode.
type Terminal struct {
	f      *os.File
	old    *term.State
	keys   chan Key
	stop   chan struct{}
	closed sync.Once
}

// EscWait is how long a lone ESC waits for the rest of a sequence before
// it counts as the Esc key.
const EscWait = 60 * time.Millisecond

// Open puts the terminal into raw mode and starts reading its keys, with
// a tick once a second.
func Open(f *os.File) (*Terminal, error) {
	old, err := term.MakeRaw(int(f.Fd()))
	if err != nil {
		return nil, err
	}
	t := &Terminal{f: f, old: old, keys: make(chan Key, 64), stop: make(chan struct{})}
	raw := make(chan []byte, 16)
	go func() {
		buf := make([]byte, 256)
		for {
			n, err := f.Read(buf)
			if n > 0 {
				raw <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				close(raw)
				return
			}
		}
	}()
	go t.loop(raw)
	return t, nil
}

// loop turns what is read into keys, decides when a lone ESC was the Esc
// key, and sends the ticks.
func (t *Terminal) loop(raw chan []byte) {
	var rest []byte
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var esc <-chan time.Time
	send := func(k Key) {
		select {
		case t.keys <- k:
		default: // a screen that does not read is not waited for
		}
	}
	for {
		select {
		case <-t.stop:
			return
		case b, ok := <-raw:
			if !ok {
				return
			}
			var keys []Key
			keys, rest = Parse(append(rest, b...))
			for _, k := range keys {
				send(k)
			}
			esc = nil
			if len(rest) > 0 {
				esc = time.After(EscWait)
			}
		case <-esc:
			esc = nil
			if len(rest) > 0 && rest[0] == 0x1b {
				send(Key{Kind: KeyEsc})
				var keys []Key
				keys, rest = Parse(rest[1:])
				for _, k := range keys {
					send(k)
				}
			}
		case <-tick.C:
			send(Key{Kind: KeyTick})
		}
	}
}

// Keys are the keys pressed, and the ticks.
func (t *Terminal) Keys() <-chan Key { return t.keys }

// Size is the terminal's in characters; 80 by 24 when it does not say.
func (t *Terminal) Size() (w, h int) {
	w, h, err := term.GetSize(int(t.f.Fd()))
	if err != nil || w < 20 || h < 10 {
		return 80, 24
	}
	return w, h
}

// Draw clears the terminal and draws the screen whole. Raw mode does not
// turn a new line into a return as well, so each line ends with both.
func (t *Terminal) Draw(s *Screen) {
	var b strings.Builder
	b.WriteString("\x1b[?25l\x1b[H\x1b[2J")
	for i, l := range s.Lines {
		if i > 0 {
			b.WriteString("\r\n")
		}
		for _, seg := range l {
			b.WriteString("\x1b[0")
			if seg.Style&Bold != 0 {
				b.WriteString(";1")
			}
			if seg.Style&Reverse != 0 {
				b.WriteString(";7")
			}
			if c := seg.Style >> 4 & 7; c != 0 {
				b.WriteString(";3" + strconv.Itoa(int(c)))
			}
			if c := seg.Style >> 7 & 7; c != 0 {
				b.WriteString(";4" + strconv.Itoa(int(c)))
			}
			b.WriteString("m")
			b.WriteString(seg.Text)
		}
		b.WriteString("\x1b[0m")
	}
	if s.ShowCursor {
		b.WriteString("\x1b[" + strconv.Itoa(s.CursorRow+1) + ";" + strconv.Itoa(s.CursorCol+1) + "H\x1b[?25h")
	}
	_, _ = t.f.WriteString(b.String())
}

// Close clears the terminal and gives it back as it was. A second call
// does nothing (D355: the wizard's signal handler closed it a second time,
// after setup had finished on another console, and panicked).
func (t *Terminal) Close() {
	t.closed.Do(func() {
		close(t.stop)
		_, _ = t.f.WriteString("\x1b[0m\x1b[H\x1b[2J\x1b[?25h")
		_ = term.Restore(int(t.f.Fd()), t.old)
	})
}
