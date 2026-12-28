// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"strings"
	"testing"
)

// "vgw show changes" shows what a commit will change (D392): the lines that
// the candidate adds and removes, with the lines around them. Before, only
// the page Changes of the web interface showed it, and the candidate is
// the one that the web interface also changes.
func TestChangesText(t *testing.T) {
	before := "a: 1\nb: 2\nc: 3\nd: 4\ne: 5\nf: 6\ng: 7\nh: 8\ni: 9\nj: 10\n"
	after := "a: 1\nb: 2\nc: three\nd: 4\ne: 5\nf: 6\ng: 7\nh: 8\ni: 9\nj: 10\nk: 11\n"
	text, added, removed := changesText(before, after)
	if added != 2 || removed != 1 {
		t.Errorf("%d added, %d removed", added, removed)
	}
	want := "  a: 1\n  b: 2\n- c: 3\n+ c: three\n  d: 4\n  e: 5\n...\n  i: 9\n  j: 10\n+ k: 11\n"
	if text != want {
		t.Errorf("the comparison:\n%s\nwant:\n%s", text, want)
	}
	if text, added, removed = changesText(before, before); text != "" || added+removed != 0 {
		t.Errorf("two texts that are the same: %q", text)
	}
	// What the command says below the comparison.
	for n, want := range map[[2]int]string{{2, 1}: "2 line(s) added, 1 removed. To use the candidate: vgw commit. To drop the changes: vgw discard.",
		{0, 0}: "The candidate is the same as the running configuration."} {
		if got := changesSummary(n[0], n[1], "candidate"); got != want {
			t.Errorf("%v: %q", n, got)
		}
	}
	if got := changesSummary(3, 0, "revision"); !strings.HasPrefix(got, "3 line(s) added, 0 removed") || strings.Contains(got, "vgw commit") {
		t.Errorf("the summary for a revision: %q", got)
	}
	if !strings.Contains(usage, "  vgw show changes [id]") {
		t.Error("the help does not have vgw show changes")
	}
}
