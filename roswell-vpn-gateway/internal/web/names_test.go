// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>
// SPDX-License-Identifier: GPL-3.0-or-later

package web

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// A name that is a link (VR-01, site-b-gw2, OUT-0001) stays on one line:
// a browser can break a line after a hyphen, and a narrow column showed
// "VR-" over "01" (user, 2026-12-23: "the clickable names should not be
// getting split"). Each link whose text is a name from the template must
// be where the style sheet keeps it on one line: directly in a table cell,
// in the crumb line, or marked as a tag, a chip or a name.
func TestNamesThatAreLinksStayOnOneLine(t *testing.T) {
	css, err := assets.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}
	// Every selector that the rule must cover.
	need := []string{"td > a", "td > strong", ".crumb a", ".tag", "a.name"}
	nowrap := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?s)([^{}]+)\{([^{}]*)\}`).FindAllStringSubmatch(string(css), -1) {
		if !strings.Contains(m[2], "white-space: nowrap") {
			continue
		}
		sels := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(m[1], "")
		for _, sel := range strings.Split(sels, ",") {
			nowrap[strings.Join(strings.Fields(sel), " ")] = true
		}
	}
	for _, sel := range need {
		if !nowrap[sel] {
			t.Errorf("style.css: %q is not kept on one line (white-space: nowrap)", sel)
		}
	}

	link := regexp.MustCompile(`<a ([^>]*)>((?:<[a-z]+[^>]*>)*)\{\{[^}]*\}\}((?:</[a-z]+>)*)</a>`)
	action := regexp.MustCompile(`\{\{[^}]*\}\}`)
	files, err := fs.Glob(assets, "assets/*.html")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := assets.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		page := string(b)
		for _, m := range link.FindAllStringSubmatchIndex(page, -1) {
			attrs := page[m[2]:m[3]]
			if regexp.MustCompile(`class="[^"]*\b(tag|chip|name|button)\b`).MatchString(attrs) {
				continue
			}
			before := action.ReplaceAllString(page[:m[0]], "")
			// The element the link is in: the last tag before it.
			open := strings.LastIndex(before, "<")
			if open >= 0 && regexp.MustCompile(`^<td[ >]`).MatchString(before[open:]) {
				continue
			}
			// In the crumb line.
			if p := strings.LastIndex(before, "<p "); p >= 0 && strings.HasPrefix(before[p:], `<p class="crumb"`) && !strings.Contains(before[p:], "</p>") {
				continue
			}
			line := strings.Count(page[:m[0]], "\n") + 1
			t.Errorf("%s:%d: the name in %q can break over two lines: put it directly in a table cell, or give the link class \"name\"", f, line, page[m[0]:m[1]])
		}
	}
}

// routeCols are the fixed columns of every routing table (D370), so that
// the tables of the Outside interfaces line up one under the other.
const routeCols = `<colgroup><col class="dest"><col class="hop"><col class="from"><col class="dist"><col class="metric"><col class="age"></colgroup>`
