// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package swanconf parses swanctl.conf syntax ("key = value" and
// "name { … }" sections). It is used to load exactly the text that was
// written to disk, and to find the VPN names defined in files this tool does
// not manage. It covers the syntax swanctl files use in practice: comments,
// quoted values and nested sections; not includes or "key = { … }" forms.
package swanconf

import (
	"fmt"
	"strings"
)

// Item is either a key/value (Section == nil) or a nested section.
type Item struct {
	Key     string
	Value   string
	Section *Section
}

// Section is a named block in order.
type Section struct {
	Name  string
	Items []Item
}

// Get returns the nested section with this name, or nil.
func (s *Section) Get(name string) *Section {
	for _, it := range s.Items {
		if it.Section != nil && it.Key == name {
			return it.Section
		}
	}
	return nil
}

// Value returns a key's value and whether it exists.
func (s *Section) Value(key string) (string, bool) {
	for _, it := range s.Items {
		if it.Section == nil && it.Key == key {
			return it.Value, true
		}
	}
	return "", false
}

// Sections lists the nested sections in order.
func (s *Section) Sections() []*Section {
	var out []*Section
	for _, it := range s.Items {
		if it.Section != nil {
			out = append(out, it.Section)
		}
	}
	return out
}

// Parse reads a swanctl file into a root section. Sections may span lines
// or sit on one line ("c1 { local_ts = 10.0.0.0/8 }"); a value runs to the
// end of the line, a closing brace or a comment.
func Parse(text string) (*Section, error) {
	p := &parser{s: text, line: 1}
	root := &Section{}
	if err := p.items(root, true); err != nil {
		return nil, fmt.Errorf("line %d: %w", p.line, err)
	}
	return root, nil
}

type parser struct {
	s    string
	i    int
	line int
}

func (p *parser) peek() byte {
	if p.i < len(p.s) {
		return p.s[p.i]
	}
	return 0
}

func (p *parser) skipSpace(newlines bool) {
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '#':
			for p.i < len(p.s) && p.s[p.i] != '\n' {
				p.i++
			}
		case c == '\n' && newlines:
			p.line++
			p.i++
		case c == ' ' || c == '\t' || c == '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) items(sec *Section, top bool) error {
	for {
		p.skipSpace(true)
		switch c := p.peek(); {
		case c == 0:
			if !top {
				return fmt.Errorf("missing } (section %q not closed)", sec.Name)
			}
			return nil
		case c == '}':
			if top {
				return fmt.Errorf("unexpected }")
			}
			p.i++
			return nil
		}
		start := p.i
		for p.i < len(p.s) && !strings.ContainsRune(" \t\r\n{}=#", rune(p.s[p.i])) {
			p.i++
		}
		name := p.s[start:p.i]
		if name == "" {
			return fmt.Errorf("expected a name, found %q", string(p.peek()))
		}
		p.skipSpace(false)
		switch p.peek() {
		case '{':
			p.i++
			child := &Section{Name: name}
			sec.Items = append(sec.Items, Item{Key: name, Section: child})
			if err := p.items(child, false); err != nil {
				return err
			}
		case '=':
			p.i++
			p.skipSpace(false)
			v, err := p.value()
			if err != nil {
				return err
			}
			sec.Items = append(sec.Items, Item{Key: name, Value: v})
		default:
			return fmt.Errorf("expected { or = after %q", name)
		}
	}
}

func (p *parser) value() (string, error) {
	if p.peek() == '"' {
		p.i++
		var b strings.Builder
		for p.i < len(p.s) {
			c := p.s[p.i]
			switch {
			case c == '\\' && p.i+1 < len(p.s):
				b.WriteByte(p.s[p.i+1])
				p.i += 2
			case c == '"':
				p.i++
				return b.String(), nil
			case c == '\n':
				return "", fmt.Errorf("unterminated quoted value")
			default:
				b.WriteByte(c)
				p.i++
			}
		}
		return "", fmt.Errorf("unterminated quoted value")
	}
	start := p.i
	for p.i < len(p.s) && !strings.ContainsRune("\n}#", rune(p.s[p.i])) {
		p.i++
	}
	return strings.TrimSpace(p.s[start:p.i]), nil
}
