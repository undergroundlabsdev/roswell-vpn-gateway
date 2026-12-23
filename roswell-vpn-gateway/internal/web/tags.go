// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"html"
	"html/template"
	"net/url"
	"strings"
)

// Tags on interfaces, Tunnel Interfaces, loopbacks and Virtual Routers
// (D203), as on addresses and VPN Connections before: a tag does nothing
// but narrow a long list to what carries it.

// tagPicks writes the tick boxes of a Tags tab: every tag, ticked when
// the object carries it.
func tagPicks(all []objTag, have []string) template.HTML {
	if len(all) == 0 {
		return template.HTML(`<p class="muted">There are no tags yet. To add a tag, go to Objects, <a href="/objects/tags">Tags</a>.</p>`)
	}
	var b strings.Builder
	b.WriteString(`<div class="radios">`)
	for _, t := range all {
		tick := ""
		if has(have, t.Name) {
			tick = " checked"
		}
		b.WriteString(`<label class="pick"><input type="checkbox" name="tags" value="` + html.EscapeString(t.Name) + `"` + tick +
			`><span class="tag tag-` + html.EscapeString(tagColor(all, t.Name)) + `">` + html.EscapeString(t.Name) + `</span></label>`)
	}
	b.WriteString(`</div>`)
	return template.HTML(b.String())
}

// tagChips writes the tags of one line of a list. Each narrows the list
// at base to what carries it.
func tagChips(all []objTag, tags []string, base string) template.HTML {
	var b strings.Builder
	for _, t := range tags {
		b.WriteString(`<a class="tag tag-` + html.EscapeString(tagColor(all, t)) + `" href="` + html.EscapeString(base+"?tag="+url.QueryEscape(t)) + `">` + html.EscapeString(t) + `</a> `)
	}
	return template.HTML(b.String())
}

// tagNote says that a list is narrowed to a tag, with the way back.
func tagNote(all []objTag, only, what, base string) template.HTML {
	if only == "" {
		return ""
	}
	return template.HTML(`<p class="note">The list shows only the ` + html.EscapeString(what) + ` with the tag <span class="tag tag-` + html.EscapeString(tagColor(all, only)) + `">` +
		html.EscapeString(only) + `</span>. <a href="` + html.EscapeString(base) + `">Show all</a></p>`)
}

// tagsOf reads the tags ticked on a form; none ticked is no tag, not
// "leave them as they are".
func tagsOf(form url.Values) []string {
	if t := form["tags"]; t != nil {
		return t
	}
	return []string{}
}
