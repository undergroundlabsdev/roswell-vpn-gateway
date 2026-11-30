// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"html"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// The list box (D179): one entry per line, with a bar of signs at its top to
// add a line, and to delete the selected line or move it up or down. The
// selected line is the one last clicked or typed in. It is what every field
// that holds several values of one kind uses: the IP addresses of an
// interface, the DNS servers, the search domains. Without the script the
// bar is not shown and the box still works: it always ends in one empty
// line, so one more entry can be added at each save, and an entry is
// removed by emptying its line. The lines hold no example text: an example
// in an empty line reads as an entry (user, 2026-11-15). The box shows four
// lines and scrolls when it holds more.

// listBox writes a list box. values is a []string, or a text with one
// entry per line.
func listBox(name, heading string, values any, canWrite bool) template.HTML {
	return listBoxWith(name, heading, values, canWrite, "")
}

// listBoxSuggest writes a list box whose lines offer the values of a
// datalist as they are typed: the names of address objects, for one.
func listBoxSuggest(name, heading string, values any, canWrite bool, datalist string) template.HTML {
	return listBoxWith(name, heading, values, canWrite, datalist)
}

func listBoxWith(name, heading string, values any, canWrite bool, datalist string) template.HTML {
	var list []string
	switch v := values.(type) {
	case []string:
		list = v
	case string:
		list = lines(v)
	}
	esc := html.EscapeString
	var b strings.Builder
	b.WriteString(`<div class="listbox" data-listbox data-name="` + esc(name) + `">`)
	// Without a heading the head row holds the buttons alone: the tab or
	// the box around it says what the list is (D215).
	b.WriteString(`<div class="lb-head"><span>` + esc(heading) + `</span>`)
	if heading == "" {
		heading = "Entry"
	}
	if canWrite {
		// Signs only, drawn with one line weight; the words are there for a screen reader and as a tip.
		for _, btn := range [][3]string{{"add", "Add a line", "M8 3v10M3 8h10"}, {"del", "Delete the selected line", "M3 8h10"}, {"up", "Move the selected line up", "M8 13V3M3.5 7.5 8 3l4.5 4.5"}, {"down", "Move the selected line down", "M8 3v10M3.5 8.5 8 13l4.5-4.5"}} {
			if btn[0] == "add" {
				b.WriteString(`<div class="lb-bar">`)
			}
			b.WriteString(`<button type="button" class="lb-btn" data-lb="` + btn[0] + `" title="` + btn[1] + `" aria-label="` + btn[1] + `"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="` + btn[2] + `"/></svg></button>`)
		}
		b.WriteString(`</div>`)
	}
	b.WriteString(`</div><div class="lb-rows">`)
	row := func(n int, value string) {
		ro := ""
		if !canWrite {
			ro = " readonly"
		}
		if datalist != "" {
			ro += ` list="` + esc(datalist) + `"`
		}
		b.WriteString(`<div class="lb-row"><input type="text" name="` + esc(name) + `" value="` + esc(value) +
			`" spellcheck="false" autocapitalize="none" autocomplete="off" aria-label="` + esc(heading) + ` ` + strconv.Itoa(n) + `"` + ro + `></div>`)
	}
	for i, v := range list {
		row(i+1, v)
	}
	if canWrite {
		row(len(list)+1, "")
	}
	b.WriteString(`</div>`)
	b.WriteString(`</div>`)
	return template.HTML(b.String())
}

// toCIDR writes an address given with a dotted subnet mask the short way:
// 10.10.10.10/255.255.255.0 becomes 10.10.10.10/24. Anything else is
// returned as it was, for the checks to speak about.
func toCIDR(s string) string {
	s = strings.TrimSpace(s)
	i := strings.IndexByte(s, '/')
	if i < 0 || !strings.Contains(s[i+1:], ".") {
		return s
	}
	mask := net.ParseIP(s[i+1:]).To4()
	if mask == nil {
		return s
	}
	ones, bits := net.IPv4Mask(mask[0], mask[1], mask[2], mask[3]).Size()
	if bits != 32 {
		return s // not a mask: the ones are not all at the front
	}
	if _, err := netip.ParseAddr(s[:i]); err != nil {
		return s
	}
	return s[:i] + "/" + strconv.Itoa(ones)
}

// listField reads a field that a list box, or a text box with one entry
// per line, sent: every value of the name, each split into its lines.
// With addresses set, a dotted subnet mask is turned into a prefix length.
func listField(r *http.Request, name string, addresses bool) []string {
	_ = r.ParseForm()
	out := []string{}
	for _, v := range r.PostForm[name] {
		for _, l := range strings.FieldsFunc(v, func(c rune) bool { return c == '\n' || c == '\r' || c == ',' }) {
			if l = strings.TrimSpace(l); l == "" {
				continue
			}
			if addresses {
				l = toCIDR(l)
			}
			if len(out) < maxPerSide {
				out = append(out, l)
			}
		}
	}
	return out
}

var reLabelKind = regexp.MustCompile(`^(?:(OUT)-\d{4}|(IN)-\d{4}|(TUN)-\d{4}|(LO)-\d{4})$`)

// chipOf gives the chip of an interface label the class of its type
// (D196): Outside, Inside and Tunnel labels each have a colour and a
// shape of their own. Anything that is no such label keeps the class it has.
func chipOf(class, text string) string {
	m := reLabelKind.FindStringSubmatch(text)
	switch {
	case m == nil:
		return class
	case m[1] != "":
		return class + " out"
	case m[2] != "":
		return class + " in"
	case m[3] != "":
		return class + " tun"
	}
	return class + " lo"
}
