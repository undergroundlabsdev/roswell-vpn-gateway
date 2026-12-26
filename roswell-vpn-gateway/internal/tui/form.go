// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package tui

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Widget is a part of a form: a paragraph, a field, a choice, a list or a
// row of buttons.
type Widget interface {
	// Lines draws it, w wide; label is the width of the labels' column.
	Lines(w, label int, focused bool) []Line
	// Focusable reports whether it can take the focus.
	Focusable() bool
	// Visible reports whether it is shown at all.
	Visible() bool
	// Key handles a key while it has the focus; false leaves the key to
	// the form (to move on, go back, scroll).
	Key(k Key) bool
	// Cursor is where the terminal's cursor stands, within its lines,
	// while it has the focus; show is false where there is none.
	Cursor(w, label int) (row, col int, show bool)
}

// Hide is embedded in the widgets: a hidden widget is not drawn and takes
// no focus.
type Hide struct{ Hidden bool }

// Visible implements Widget.
func (h *Hide) Visible() bool { return !h.Hidden }

// mark is the start of a line: ">" where the focus is, so that it is
// seen without colour (D21).
func mark(focused bool) string {
	if focused {
		return "> "
	}
	return "  "
}

func pad(s string, n int) string {
	if k := utf8.RuneCountInString(s); k < n {
		return s + strings.Repeat(" ", n-k)
	}
	return s
}

// Wrap breaks text into lines of at most w characters, at spaces. A new
// line in the text starts a new line; an empty line stays empty.
func Wrap(text string, w int) []string {
	if w < 10 {
		w = 10
	}
	var out []string
	for _, para := range strings.Split(text, "\n") {
		// A line that fits keeps its spacing: columns and indents.
		if utf8.RuneCountInString(para) <= w {
			out = append(out, strings.TrimRight(para, " "))
			continue
		}
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, word := range words {
			for utf8.RuneCountInString(word) > w {
				if cur != "" {
					out = append(out, cur)
					cur = ""
				}
				r := []rune(word)
				out = append(out, string(r[:w]))
				word = string(r[w:])
			}
			switch {
			case cur == "":
				cur = word
			case utf8.RuneCountInString(cur)+1+utf8.RuneCountInString(word) <= w:
				cur += " " + word
			default:
				out = append(out, cur)
				cur = word
			}
		}
		out = append(out, cur)
	}
	return out
}

// Para is text, wrapped to the width.
type Para struct {
	Hide
	Text   string
	Style  Style
	Indent int
	// Hang indents the lines after the first, as for a list item.
	Hang int
}

// Lines implements Widget.
func (p *Para) Lines(w, _ int, _ bool) []Line {
	var out []Line
	for i, l := range Wrap(p.Text, w-2-p.Indent-p.Hang) {
		lead := "  " + strings.Repeat(" ", p.Indent)
		if i > 0 {
			lead += strings.Repeat(" ", p.Hang)
		}
		out = append(out, Text(lead+l, p.Style))
	}
	return out
}

// Focusable implements Widget.
func (p *Para) Focusable() bool { return false }

// Key implements Widget.
func (p *Para) Key(Key) bool { return false }

// Cursor implements Widget.
func (p *Para) Cursor(int, int) (int, int, bool) { return 0, 0, false }

// Picture is lines drawn as they are, spaces and colours kept: a small
// picture made of characters.
type Picture struct {
	Hide
	Art []Line
}

// Lines implements Widget.
func (p *Picture) Lines(int, int, bool) []Line {
	var out []Line
	for _, l := range p.Art {
		out = append(out, append(Line{{"  ", Plain}}, l...))
	}
	return out
}

// Focusable implements Widget.
func (p *Picture) Focusable() bool { return false }

// Key implements Widget.
func (p *Picture) Key(Key) bool { return false }

// Cursor implements Widget.
func (p *Picture) Cursor(int, int) (int, int, bool) { return 0, 0, false }

// Paint makes a line of text in one style, with the characters in marks
// in another: lights on a picture.
func Paint(text string, st Style, marks string, mark Style) Line {
	var l Line
	for _, r := range text {
		want := st
		if strings.ContainsRune(marks, r) {
			want = mark
		}
		if n := len(l); n > 0 && l[n-1].Style == want {
			l[n-1].Text += string(r)
		} else {
			l = append(l, Seg{string(r), want})
		}
	}
	return l
}

// Field is a line of text to type: an address, a name, a password.
type Field struct {
	Hide
	Label string
	Value string
	// Secret shows a star for each character.
	Secret bool
	// Width of the box; 30 when 0.
	Width int
	// Max characters; 253 when 0.
	Max int
	// Hint follows the box, in words.
	Hint string
	// Err is shown under the field, when the value was refused.
	Err string
	// ReadOnly shows the value as text, with no box, and takes no focus.
	ReadOnly bool
	pos      int  // the cursor, in characters
	placed   bool // pos is set
}

func (f *Field) width() int {
	if f.Width > 0 {
		return f.Width
	}
	return 30
}

func (f *Field) runes() []rune { return []rune(f.Value) }

func (f *Field) cursor() int {
	n := len(f.runes())
	if !f.placed || f.pos > n {
		f.pos, f.placed = n, true
	}
	return f.pos
}

// window is the part of the value the box shows, and where it starts.
func (f *Field) window() (shown string, start int) {
	r := f.runes()
	if f.Secret {
		r = []rune(strings.Repeat("*", len(r)))
	}
	// The box has a cell more than its width, for the cursor after the
	// last character.
	w := f.width() + 1
	pos := f.cursor()
	if pos >= w {
		start = pos - w + 1
	}
	end := start + w
	if end > len(r) {
		end = len(r)
	}
	return string(r[start:end]), start
}

// Lines implements Widget.
func (f *Field) Lines(w, label int, focused bool) []Line {
	if f.ReadOnly {
		value := f.Value
		if value == "" {
			value = "(none)"
		}
		var out []Line
		for i, l := range Wrap(value, w-label-4) {
			lead := strings.Repeat(" ", label+4)
			if i == 0 {
				lead = mark(false) + pad(f.Label, label) + "  "
			}
			out = append(out, Text(lead+l, Plain))
		}
		if f.Hint != "" {
			for _, l := range Wrap(f.Hint, w-label-6) {
				out = append(out, Text(strings.Repeat(" ", label+4)+l, Plain))
			}
		}
		return out
	}
	shown, _ := f.window()
	box := "[" + pad(shown, f.width()+1) + "]"
	st := Plain
	if focused {
		st = Reverse
	}
	first := Line{{mark(focused) + pad(f.Label, label) + " ", Plain}, {box, st}}
	out := []Line{first}
	if f.Hint != "" {
		rest := w - first.Width() - 1
		if hint := Wrap(f.Hint, w-label-6); utf8.RuneCountInString(f.Hint) <= rest {
			out[0] = append(out[0], Seg{" " + f.Hint, Plain})
		} else {
			for _, l := range hint {
				out = append(out, Text(strings.Repeat(" ", label+4)+l, Plain))
			}
		}
	}
	if f.Err != "" {
		for i, l := range Wrap(f.Err, w-label-8) {
			lead := "  "
			if i == 0 {
				lead = "! "
			}
			out = append(out, Text(strings.Repeat(" ", label+4)+lead+l, Bold))
		}
	}
	return out
}

// Focusable implements Widget.
func (f *Field) Focusable() bool { return !f.ReadOnly }

// Key implements Widget.
func (f *Field) Key(k Key) bool {
	r := f.runes()
	pos := f.cursor()
	max := f.Max
	if max == 0 {
		max = 253
	}
	switch k.Kind {
	case KeyRune:
		if !unicode.IsPrint(k.Rune) || len(r) >= max {
			return true
		}
		r = append(r[:pos], append([]rune{k.Rune}, r[pos:]...)...)
		pos++
	case KeyBackspace:
		if pos > 0 {
			r = append(r[:pos-1], r[pos:]...)
			pos--
		}
	case KeyDelete:
		if pos < len(r) {
			r = append(r[:pos], r[pos+1:]...)
		}
	case KeyLeft:
		if pos > 0 {
			pos--
		}
	case KeyRight:
		if pos < len(r) {
			pos++
		}
	case KeyHome:
		pos = 0
	case KeyEnd:
		pos = len(r)
	default:
		return false
	}
	if string(r) != f.Value {
		f.Err = ""
	}
	f.Value, f.pos = string(r), pos
	return true
}

// Cursor implements Widget.
func (f *Field) Cursor(_, label int) (int, int, bool) {
	_, start := f.window()
	return 0, 2 + label + 1 + 1 + f.cursor() - start, true
}

// Choice is one of a few options, shown one per line.
type Choice struct {
	Hide
	Label   string
	Options []string
	Sel     int
	// Changed is called when the choice changes.
	Changed func()
}

// Lines implements Widget.
func (c *Choice) Lines(_, label int, focused bool) []Line {
	var out []Line
	for i, o := range c.Options {
		lead := pad("", label)
		if i == 0 {
			lead = pad(c.Label, label)
		}
		dot, st := "( ) ", Plain
		if i == c.Sel {
			dot = "(*) "
			if focused {
				st = Reverse
			}
		}
		out = append(out, Line{{mark(focused && i == c.Sel) + lead + " ", Plain}, {dot + o, st}})
	}
	return out
}

// Focusable implements Widget.
func (c *Choice) Focusable() bool { return true }

// Key implements Widget: Up and Down choose, and move on past the ends.
func (c *Choice) Key(k Key) bool {
	old := c.Sel
	switch {
	case k.Kind == KeyUp && c.Sel > 0:
		c.Sel--
	case k.Kind == KeyDown && c.Sel < len(c.Options)-1:
		c.Sel++
	case k.Kind == KeyRune && k.Rune == ' ':
		c.Sel = (c.Sel + 1) % len(c.Options)
	default:
		return false
	}
	if c.Sel != old && c.Changed != nil {
		c.Changed()
	}
	return true
}

// Cursor implements Widget.
func (c *Choice) Cursor(int, int) (int, int, bool) { return 0, 0, false }

// Spin is one of many options on one line, changed with Left and Right.
type Spin struct {
	Hide
	Label   string
	Options []string
	Sel     int
	Hint    string
}

// Lines implements Widget.
func (s *Spin) Lines(_, label int, focused bool) []Line {
	st := Plain
	if focused {
		st = Reverse
	}
	l := Line{{mark(focused) + pad(s.Label, label) + " ", Plain}, {"< " + s.Options[s.Sel] + " >", st}}
	if s.Hint != "" {
		l = append(l, Seg{" " + s.Hint, Plain})
	}
	return []Line{l}
}

// Focusable implements Widget.
func (s *Spin) Focusable() bool { return true }

// Key implements Widget.
func (s *Spin) Key(k Key) bool {
	switch {
	case k.Kind == KeyLeft && s.Sel > 0:
		s.Sel--
	case k.Kind == KeyRight && s.Sel < len(s.Options)-1:
		s.Sel++
	case k.Kind == KeyLeft, k.Kind == KeyRight:
	default:
		return false
	}
	return true
}

// Cursor implements Widget.
func (s *Spin) Cursor(int, int) (int, int, bool) { return 0, 0, false }

// List is one of many options, a few lines of them shown at a time, found
// by typing part of a name.
type List struct {
	Hide
	Label   string
	Options []string
	Sel     int
	// Rows shown; 6 when 0.
	Rows   int
	search string
	top    int
}

func (l *List) rows() int {
	if l.Rows > 0 {
		return l.Rows
	}
	return 6
}

// Lines implements Widget.
func (l *List) Lines(w, label int, focused bool) []Line {
	head := l.Options[l.Sel]
	if focused {
		head += "    type to search"
		if l.search != "" {
			head = l.Options[l.Sel] + "    search: " + l.search
		}
	}
	out := []Line{Text(mark(false)+pad(l.Label, label)+" "+head, Plain)}
	rows := l.rows()
	if l.Sel < l.top {
		l.top = l.Sel
	}
	if l.Sel >= l.top+rows {
		l.top = l.Sel - rows + 1
	}
	for i := l.top; i < l.top+rows && i < len(l.Options); i++ {
		st, lead := Plain, "  "
		if i == l.Sel {
			lead = "* "
			if focused {
				lead, st = "> ", Reverse
			}
		}
		out = append(out, Line{{strings.Repeat(" ", label+3), Plain}, {lead + pad(l.Options[i], 32), st}})
	}
	return out
}

// Focusable implements Widget.
func (l *List) Focusable() bool { return true }

// Key implements Widget.
func (l *List) Key(k Key) bool {
	switch k.Kind {
	case KeyUp:
		if l.Sel == 0 {
			return false
		}
		l.Sel--
	case KeyDown:
		if l.Sel == len(l.Options)-1 {
			return false
		}
		l.Sel++
	case KeyPgUp:
		l.Sel -= l.rows()
	case KeyPgDn:
		l.Sel += l.rows()
	case KeyHome:
		l.Sel = 0
	case KeyEnd:
		l.Sel = len(l.Options) - 1
	case KeyBackspace:
		if r := []rune(l.search); len(r) > 0 {
			l.search = string(r[:len(r)-1])
		}
		l.find()
	case KeyRune:
		l.search += string(k.Rune)
		l.find()
	default:
		return false
	}
	if l.Sel < 0 {
		l.Sel = 0
	}
	if l.Sel >= len(l.Options) {
		l.Sel = len(l.Options) - 1
	}
	return true
}

// find chooses the first option that holds the search, at the start of a
// part of its name before the rest.
func (l *List) find() {
	q := strings.ToLower(l.search)
	if q == "" {
		return
	}
	best := -1
	for i, o := range l.Options {
		lo := strings.ToLower(o)
		for _, part := range strings.FieldsFunc(lo, func(r rune) bool { return r == '/' || r == '_' || r == ' ' }) {
			if strings.HasPrefix(part, q) {
				l.Sel = i
				return
			}
		}
		if best < 0 && strings.Contains(lo, q) {
			best = i
		}
	}
	if best >= 0 {
		l.Sel = best
	}
}

// Cursor implements Widget.
func (l *List) Cursor(int, int) (int, int, bool) { return 0, 0, false }

// Buttons are the actions of a screen. Enter on one ends the form with its
// name.
type Buttons struct {
	Hide
	Names []string
	Sel   int
}

// Lines implements Widget.
func (b *Buttons) Lines(_, _ int, focused bool) []Line {
	l := Line{{mark(focused), Plain}}
	for i, n := range b.Names {
		st, text := Plain, "[ "+n+" ]"
		if i == b.Sel && focused {
			st, text = Reverse, "> "+n+" <"
		}
		l = append(l, Seg{"  ", Plain}, Seg{text, st})
	}
	return []Line{l}
}

// Focusable implements Widget.
func (b *Buttons) Focusable() bool { return len(b.Names) > 0 }

// Key implements Widget.
func (b *Buttons) Key(k Key) bool {
	switch {
	case k.Kind == KeyLeft && b.Sel > 0:
		b.Sel--
	case k.Kind == KeyRight && b.Sel < len(b.Names)-1:
		b.Sel++
	case k.Kind == KeyLeft, k.Kind == KeyRight:
	default:
		return false
	}
	return true
}

// Cursor implements Widget.
func (b *Buttons) Cursor(int, int) (int, int, bool) { return 0, 0, false }

// Form is one screen: a title bar, widgets, a message and the keys at the
// foot.
type Form struct {
	Title   string
	Step    string
	Widgets []Widget
	// Focus is the index of the widget with the focus; the first that can
	// take it when it is out of range or cannot.
	Focus int
	// Message is shown above the foot; Alert marks it as a refusal.
	Message string
	Alert   bool
	// Footer says which keys do what.
	Footer string
	scroll int
	manual bool
}

// Esc is what Key returns when Esc was pressed.
const Esc = "esc"

// DefaultFooter is the foot of a form with fields.
const DefaultFooter = "Tab/Down: next   Shift+Tab/Up: back   Enter: select   Esc: previous screen"

func (f *Form) usable(i int) bool {
	return i >= 0 && i < len(f.Widgets) && f.Widgets[i].Visible() && f.Widgets[i].Focusable()
}

func (f *Form) fixFocus() {
	if f.usable(f.Focus) {
		return
	}
	for i := range f.Widgets {
		if f.usable(i) {
			f.Focus = i
			return
		}
	}
	f.Focus = -1
}

func (f *Form) move(by int) {
	for i := f.Focus + by; i >= 0 && i < len(f.Widgets); i += by {
		if f.usable(i) {
			f.Focus, f.manual = i, false
			return
		}
	}
}

// FocusOn gives the focus to a widget.
func (f *Form) FocusOn(w Widget) {
	for i, x := range f.Widgets {
		if x == w {
			f.Focus, f.manual = i, false
		}
	}
}

// Key handles a key. It returns the name of the button Enter was pressed
// on, Esc for the Esc key, and "" otherwise.
func (f *Form) Key(k Key) string {
	f.fixFocus()
	if k.Kind == KeyEsc {
		return Esc
	}
	if k.Kind == KeyTick || k.Kind == KeyRedraw {
		return ""
	}
	if f.Focus >= 0 {
		w := f.Widgets[f.Focus]
		if b, ok := w.(*Buttons); ok && k.Kind == KeyEnter {
			return b.Names[b.Sel]
		}
		if w.Key(k) {
			f.manual = false
			return ""
		}
	}
	switch k.Kind {
	case KeyTab, KeyDown, KeyEnter:
		f.move(1)
	case KeyBacktab, KeyUp:
		f.move(-1)
	case KeyPgUp:
		f.scroll -= 5
		f.manual = true
	case KeyPgDn:
		f.scroll += 5
		f.manual = true
	}
	return ""
}

// labelWidth counts the labels of hidden widgets too, so that a field that
// a choice shows does not move the others (D386).
func (f *Form) labelWidth() int {
	n := 0
	for _, w := range f.Widgets {
		var l string
		switch x := w.(type) {
		case *Field:
			l = x.Label
		case *Choice:
			l = x.Label
		case *Spin:
			l = x.Label
		case *List:
			l = x.Label
		}
		if k := utf8.RuneCountInString(l); k > n {
			n = k
		}
	}
	if n > 28 {
		n = 28
	}
	return n
}

// Render draws the form on a terminal w by h characters. The text is at
// most 80 wide, so that it reads well on a wide terminal too.
func (f *Form) Render(w, h int) *Screen {
	f.fixFocus()
	cw := w - 1
	if cw > 80 {
		cw = 80
	}
	label := f.labelWidth()
	s := &Screen{}
	bar := " Roswell VPN Gateway setup"
	if f.Title != "" {
		bar += ": " + f.Title
	}
	right := f.Step + " "
	if gap := w - utf8.RuneCountInString(bar) - utf8.RuneCountInString(right); gap > 0 {
		bar += strings.Repeat(" ", gap) + right
	}
	s.Lines = append(s.Lines, Text(pad(bar, w), Reverse|Bold), Line{})

	// The body, with where the focused widget's lines are.
	var body []Line
	focusTop, focusEnd := -1, -1
	curRow, curCol, curShow := 0, 0, false
	for i, x := range f.Widgets {
		if !x.Visible() {
			continue
		}
		lines := x.Lines(cw, label, i == f.Focus)
		if i == f.Focus {
			focusTop, focusEnd = len(body), len(body)+len(lines)
			if r, c, ok := x.Cursor(cw, label); ok {
				curRow, curCol, curShow = len(body)+r, c, true
			}
		}
		body = append(body, lines...)
	}
	foot := 2 // the message and the keys
	room := h - len(s.Lines) - foot - 1
	if room < 3 {
		room = 3
	}
	if !f.manual && focusTop >= 0 {
		if focusEnd > f.scroll+room {
			f.scroll = focusEnd - room
		}
		if focusTop < f.scroll {
			f.scroll = focusTop
		}
	}
	if f.scroll > len(body)-room {
		f.scroll = len(body) - room
	}
	if f.scroll < 0 {
		f.scroll = 0
	}
	for i := 0; i < room; i++ {
		n := f.scroll + i
		switch {
		case i == 0 && f.scroll > 0:
			s.Lines = append(s.Lines, Text("  ^ more above (PgUp)", Bold))
		case i == room-1 && n < len(body)-1:
			s.Lines = append(s.Lines, Text("  v more below (PgDn)", Bold))
		case n < len(body):
			s.Lines = append(s.Lines, body[n])
		default:
			s.Lines = append(s.Lines, Line{})
		}
	}
	if curShow && curRow >= f.scroll && curRow < f.scroll+room {
		s.ShowCursor, s.CursorRow, s.CursorCol = true, 2+curRow-f.scroll, curCol
	}
	msg := Line{}
	if f.Message != "" {
		st, lead := Plain, "  "
		if f.Alert {
			st, lead = Bold, "! "
		}
		msg = Text(lead+f.Message, st)
	}
	footer := f.Footer
	if footer == "" {
		footer = DefaultFooter
	}
	s.Lines = append(s.Lines, Line{}, msg, Text(pad(" "+footer, w), Reverse))
	// The lines that are not drawn: a screen of exactly h lines.
	for len(s.Lines) > h {
		s.Lines = append(s.Lines[:len(s.Lines)-4], s.Lines[len(s.Lines)-3:]...)
	}
	return s
}
