// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"strings"
	"testing"
)

// F41 (D363): a small text whose aliases write out to gigabytes is refused
// before it is decoded, whatever the anchor is on; what the product itself
// writes is not.
func TestAnchorsAndAliasesAreRefused(t *testing.T) {
	bomb := "schema_version: 1\ntags:\n  - {name: t0, color: red, comment: &c " + strings.Repeat("x", 100000) + "}\n" + strings.Repeat("  - {name: t, color: red, comment: *c}\n", 100)
	if c, err := Parse([]byte(bomb)); err != nil {
		t.Fatalf("the library refuses it by itself now: %v", err)
	} else if b, _ := c.Marshal(); len(b) < 10_000_000 {
		t.Fatalf("written out it has %d bytes", len(b))
	}
	for what, c := range map[string]struct{ text, want string }{
		"a long text named again": {bomb, "&c names a value"},
		"an alias":                {"a: &x 1\nb: *x\n", "line 1: &x"},
		"a mapping":               {"a: &m {b: 1}\n", "&m"},
		"a merge":                 {"a: 1\nb:\n  <<: *m\n", "unknown anchor"},
		"a key":                   {"&k a: 1\n", "&k"},
		"too long":                {"a: " + strings.Repeat("x", MaxText), "larger than 4 MB"},
	} {
		if err := Syntax([]byte(c.text)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %.200v", what, err)
		}
	}
	for what, text := range map[string]string{"a comment with them": "a: \"&x and *y\" # &x *y\n", "plain": "schema_version: 1\n", "nothing": "", "the placeholder": "a: '********'\n", "what is written": keyed} {
		if err := Syntax([]byte(text)); err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
}
