// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package tui

import (
	"strings"
	"testing"
)

func kinds(keys []Key) []KeyKind {
	var out []KeyKind
	for _, k := range keys {
		out = append(out, k.Kind)
	}
	return out
}

func TestParse(t *testing.T) {
	keys, rest := Parse([]byte("a\x1b[A\x1b[B\x1bOC\x1b[Z\t\r\n\x7f\x1b[3~\x1b[5~\x03é"))
	want := []KeyKind{KeyRune, KeyUp, KeyDown, KeyRight, KeyBacktab, KeyTab, KeyEnter, KeyBackspace, KeyDelete, KeyPgUp, KeyRune}
	if got := kinds(keys); len(rest) != 0 || len(got) != len(want) {
		t.Fatalf("%v rest %q", got, rest)
	}
	for i, k := range kinds(keys) {
		if k != want[i] {
			t.Fatalf("key %d: %v, want %v", i, k, want[i])
		}
	}
	if keys[len(keys)-1].Rune != 'é' {
		t.Errorf("rune %q", keys[len(keys)-1].Rune)
	}
	// A sequence cut in two is kept for the rest; a lone ESC too.
	if keys, rest := Parse([]byte("x\x1b[")); len(keys) != 1 || string(rest) != "\x1b[" {
		t.Errorf("%v %q", keys, rest)
	}
	if keys, rest := Parse([]byte("\x1b")); len(keys) != 0 || string(rest) != "\x1b" {
		t.Errorf("%v %q", keys, rest)
	}
	// Esc followed by a key that does not start a sequence.
	if keys, _ := Parse([]byte("\x1bq")); len(keys) != 2 || keys[0].Kind != KeyEsc || keys[1].Rune != 'q' {
		t.Errorf("%v", keys)
	}
}

func TestWrap(t *testing.T) {
	got := Wrap("one two three four five\n\nsix", 10)
	want := []string{"one two", "three four", "five", "", "six"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", got)
	}
}

func typeIn(f *Form, s string) {
	for _, r := range s {
		f.Key(Key{Kind: KeyRune, Rune: r})
	}
}

func TestFieldEditing(t *testing.T) {
	fd := &Field{Label: "IP address", Width: 8}
	f := &Form{Widgets: []Widget{fd}}
	typeIn(f, "10.0.0.15")
	f.Key(Key{Kind: KeyLeft})
	f.Key(Key{Kind: KeyBackspace})
	f.Key(Key{Kind: KeyHome})
	f.Key(Key{Kind: KeyDelete})
	if fd.Value != "0.0.0.5" {
		t.Fatalf("%q", fd.Value)
	}
	// A value longer than its box shows the part with the cursor.
	fd.Value = "abcdefghijkl"
	f.Key(Key{Kind: KeyEnd})
	if shown, start := fd.window(); shown != "efghijkl" || start != 4 {
		t.Fatalf("%q %d", shown, start)
	}
	// A secret shows stars, and an error goes once the value changes.
	pw := &Field{Label: "Password", Secret: true, Err: "too short"}
	f = &Form{Widgets: []Widget{pw}}
	typeIn(f, "abc")
	if strings.Contains(f.Render(80, 24).String(), "abc") || pw.Err != "" {
		t.Fatalf("%s / %q", f.Render(80, 24), pw.Err)
	}
}

func TestFocusAndButtons(t *testing.T) {
	a, b := &Field{Label: "A"}, &Field{Label: "B", Hide: Hide{Hidden: true}}
	c := &Choice{Label: "C", Options: []string{"one", "two"}}
	bt := &Buttons{Names: []string{"Back", "Next"}, Sel: 1}
	f := &Form{Widgets: []Widget{&Para{Text: "hello"}, a, b, c, bt}}
	f.Key(Key{Kind: KeyTab})
	if f.Widgets[f.Focus] != c {
		t.Fatalf("Tab went to %d, past the hidden field to the choice", f.Focus)
	}
	f.Key(Key{Kind: KeyDown})
	if c.Sel != 1 || f.Widgets[f.Focus] != c {
		t.Fatalf("Down in the choice: sel %d focus %d", c.Sel, f.Focus)
	}
	f.Key(Key{Kind: KeyDown}) // at the end of the choice: on to the buttons
	if f.Widgets[f.Focus] != bt {
		t.Fatalf("focus %d", f.Focus)
	}
	f.Key(Key{Kind: KeyLeft})
	if got := f.Key(Key{Kind: KeyEnter}); got != "Back" {
		t.Fatalf("Enter gave %q", got)
	}
	if got := f.Key(Key{Kind: KeyEsc}); got != Esc {
		t.Fatalf("Esc gave %q", got)
	}
}

// The screen has exactly the terminal's lines, none wider, and the focus is
// marked with ">" as well as by reverse video (D21).
func TestRenderFitsAndMarksFocus(t *testing.T) {
	var ws []Widget
	ws = append(ws, &Para{Text: strings.Repeat("word ", 60)})
	for i := 0; i < 15; i++ {
		ws = append(ws, &Field{Label: "Field", Hint: "a hint that is long enough to go on its own line below the field box"})
	}
	ws = append(ws, &Buttons{Names: []string{"Next"}})
	f := &Form{Title: "Test", Step: "Step 1 of 9", Widgets: ws, Focus: len(ws) - 1}
	s := f.Render(80, 24)
	if len(s.Lines) != 24 {
		t.Fatalf("%d lines", len(s.Lines))
	}
	for i, l := range s.Lines {
		if l.Width() > 80 {
			t.Errorf("line %d is %d wide: %q", i, l.Width(), l.String())
		}
	}
	text := s.String()
	if !strings.Contains(text, "> Next <") || !strings.Contains(text, "more above") || !strings.Contains(text, "Step 1 of 9") {
		t.Fatalf("%s", text)
	}
	// Scrolled to the top, the first field shows and the buttons do not.
	f.Key(Key{Kind: KeyPgUp})
	f.Key(Key{Kind: KeyPgUp})
	f.Key(Key{Kind: KeyPgUp})
	f.Key(Key{Kind: KeyPgUp})
	f.Key(Key{Kind: KeyPgUp})
	f.Key(Key{Kind: KeyPgUp})
	if text := f.Render(80, 24).String(); strings.Contains(text, "Next") || !strings.Contains(text, "more below") {
		t.Fatalf("%s", text)
	}
}

func TestListSearch(t *testing.T) {
	l := &List{Label: "Time zone", Options: []string{"UTC", "America/New_York", "Europe/Berlin", "Europe/London"}}
	f := &Form{Widgets: []Widget{l}}
	typeIn(f, "lon")
	if l.Options[l.Sel] != "Europe/London" {
		t.Fatalf("%s", l.Options[l.Sel])
	}
	f.Key(Key{Kind: KeyBackspace})
	f.Key(Key{Kind: KeyBackspace})
	f.Key(Key{Kind: KeyBackspace})
	typeIn(f, "new")
	if l.Options[l.Sel] != "America/New_York" {
		t.Fatalf("%s", l.Options[l.Sel])
	}
	f.Key(Key{Kind: KeyUp})
	if l.Sel != 0 {
		t.Fatalf("%d", l.Sel)
	}
}

// A line that fits keeps its spacing; a value as long as its box shows
// whole, with the cursor after it; a list item hangs under its first word.
func TestSpacingAndFullFields(t *testing.T) {
	if got := Wrap("[    ] Set the time", 40); len(got) != 1 || got[0] != "[    ] Set the time" {
		t.Fatalf("%q", got)
	}
	fd := &Field{Label: "Date", Value: "2026-11-29", Width: 10}
	if shown, start := fd.window(); shown != "2026-11-29" || start != 0 {
		t.Fatalf("%q %d", shown, start)
	}
	p := &Para{Text: "- " + strings.Repeat("word ", 30), Hang: 2}
	lines := p.Lines(40, 0, false)
	if len(lines) < 2 || !strings.HasPrefix(lines[1].String(), "    word") {
		t.Fatalf("%q", lines[1].String())
	}
	ro := &Field{Label: "Detail", Value: strings.Repeat("enX0 (DOWN), ", 10), ReadOnly: true}
	lines = ro.Lines(60, 10, false)
	if l := lines[1].String(); len(lines) < 2 || !strings.HasPrefix(l, strings.Repeat(" ", 14)) || l[14] == ' ' {
		t.Fatalf("%q", lines[1].String())
	}
}

// A picture keeps its spacing and puts its marks in their own colour.
func TestPaintAndPicture(t *testing.T) {
	l := Paint("(  *  *  )", Green, "*", Yellow|Bold)
	if l.String() != "(  *  *  )" || len(l) != 5 || l[1].Style != Yellow|Bold || l[0].Style != Green {
		t.Fatalf("%+v", l)
	}
	p := &Picture{Art: []Line{l, Paint("   /  \\", Cyan, "", 0)}}
	got := p.Lines(80, 0, false)
	if len(got) != 2 || got[1].String() != "     /  \\" {
		t.Fatalf("%q", got[1].String())
	}
}

// A background colour goes into bits of its own and is drawn as such.
func TestBackground(t *testing.T) {
	st := Cyan | Background(Blue)
	if st>>4&7 != 6 || st>>7&7 != 4 {
		t.Fatalf("%b", st)
	}
}

// A field that a choice shows or hides does not move the others: the label
// column is as wide with it hidden as shown (seen on the Date and time
// screen of the setup wizard, D386).
func TestTheLabelColumnDoesNotMove(t *testing.T) {
	how := &Choice{Label: "Time servers", Options: []string{"ntp.org", "These time servers", "Off"}}
	extra := &Field{Label: "Secondary time server", Hide: Hide{Hidden: true}}
	f := &Form{Widgets: []Widget{how, extra}}
	col := func() int {
		for _, line := range strings.Split(f.Render(80, 24).String(), "\n") {
			if i := strings.Index(line, "ntp.org"); i >= 0 {
				return i
			}
		}
		t.Fatalf("no choice drawn:\n%s", f.Render(80, 24))
		return 0
	}
	hidden := col()
	extra.Hidden = false
	if shown := col(); shown != hidden {
		t.Errorf("the choice is at column %d with the field hidden, %d with it shown", hidden, shown)
	}
}
