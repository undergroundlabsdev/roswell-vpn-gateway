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

// The Overview shows its lists on tabs (D377): the notes and the tiles
// stay above them; VPN Connections is the first tab; BGP, OSPF, BFD and
// Watchdog are there only when they have something to show; the filter
// keeps the tab.
func TestOverviewTabs(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	b.in()
	f.watch = map[string]any{"running": true,
		"events": []map[string]any{{"at": "2026-11-29T23:51:59Z", "what": "roswell-ike-VR-OUT-0004.service", "did": "restarted", "why": "it did not answer for 45 seconds"}}}
	page := b.do("GET", "/status", nil, "").Body.String()
	for _, want := range []string{`<nav class="tabs" aria-label="Parts of the Overview">`,
		`<a href="/status" aria-current="page">VPN Connections <span class="count">`,
		`<a href="/status?tab=interfaces">Interfaces <span class="count">`,
		`<a href="/status?tab=bgp">BGP <span class="count">`, `<a href="/status?tab=ospf">OSPF <span class="count">`,
		`<a href="/status?tab=watchdog">Watchdog <span class="count">1</span></a>`,
		`<div class="tiles">`, "<h2>VPN Connections</h2>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the VPN Connections tab lacks %q", want)
		}
	}
	for _, not := range []string{"<h2>Interfaces</h2>", "<h2>BGP neighbors</h2>", "<h2>OSPF neighbors</h2>", "<h2>Watchdog</h2>"} {
		if strings.Contains(page, not) {
			t.Errorf("the VPN Connections tab shows %q", not)
		}
	}
	for tab, want := range map[string]string{"interfaces": "<h2>Interfaces</h2>", "bgp": "<h2>BGP neighbors</h2>", "ospf": "<h2>OSPF neighbors</h2>", "watchdog": "<h2>Watchdog</h2>"} {
		page := b.do("GET", "/status?tab="+tab, nil, "").Body.String()
		if !strings.Contains(page, want) || strings.Contains(page, "<h2>VPN Connections</h2>") || !strings.Contains(page, `<div class="tiles">`) {
			t.Errorf("tab %s: its own list, the tiles and not the VPN Connections are expected", tab)
		}
		if !strings.Contains(page, `href="/status?tab=`+tab+`" aria-current="page"`) {
			t.Errorf("tab %s is not marked as open", tab)
		}
		// The filter keeps the tab.
		if !strings.Contains(page, `<input type="hidden" name="tab" value="`+tab+`">`) {
			t.Errorf("tab %s: the filter loses the tab", tab)
		}
	}
	if page := b.do("GET", "/status?tab=interfaces&q=enX1", nil, "").Body.String(); !strings.Contains(page, `href="/status?tab=interfaces">Show all</a>`) {
		t.Error("Show all leaves the tab")
	}
	// A tab that is not known, or has nothing to show, is the first tab.
	f.watch = map[string]any{"running": true}
	for _, tab := range []string{"nonsense", "watchdog"} {
		page := b.do("GET", "/status?tab="+tab, nil, "").Body.String()
		if !strings.Contains(page, "<h2>VPN Connections</h2>") || strings.Contains(page, "tab=watchdog") {
			t.Errorf("tab %s does not lead to the first tab", tab)
		}
	}
}

// The Overview is a status page for a NOC (D378): a health strip says in
// one look what is not up; the VPN Connections that need action come
// first, with a mark; the page can reload itself.
func TestOverviewForANOC(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	b.in()
	vpns := []map[string]any{
		{"name": "a-up", "state": "up", "peer": "192.0.2.1", "parts": 1, "parts_up": 1},
		{"name": "b-disabled", "state": "disabled", "parts": 1},
		{"name": "c-partial", "state": "up", "peer": "192.0.2.3", "parts": 2, "parts_up": 1},
		{"name": "d-down", "state": "down", "peer": "192.0.2.4", "parts": 1},
		{"name": "e-p1", "state": "p1", "peer": "192.0.2.5", "parts": 1},
		{"name": "f-connecting", "state": "connecting", "peer": "192.0.2.6", "parts": 1},
		{"name": "g-standby", "state": "standby", "peer": "192.0.2.7", "parts": 1},
	}
	bgp := []map[string]any{{"virtual_router": "VR-01", "address": "169.254.1.2", "remote_as": 64512, "state": "up"},
		{"virtual_router": "VR-02", "address": "169.254.9.9", "remote_as": 64999, "state": "connecting", "detail": "Active"}}
	f.more = func(method, path string, body any) (int, any, bool) {
		if path == "/api/v1/status" {
			return 200, map[string]any{"tunnels": vpns, "bgp": bgp, "port_list": []map[string]any{}}, true
		}
		return 0, nil, false
	}
	page := b.do("GET", "/status", nil, "").Body.String()
	for _, want := range []string{`<section class="health bad" role="status">`,
		"<strong>2 of 6 VPN Connections are not up:</strong> d-down, f-connecting.",
		"<strong>2 VPN Connections are only partly up:</strong> e-p1, c-partial.",
		"<strong>1 of 2 BGP neighbors is not up:</strong> 169.254.9.9.",
		`<div class="tile bad">`,
		`<select id="autoreload" data-autoreload>`, `<option value="0">Off</option>`, `<option value="10">10 s</option>`, `<option value="30">30 s</option>`, `<option value="60">1 min</option>`, `<option value="300">5 min</option>`,
		`data-autoreload-box hidden`, "Updated "} {
		if !strings.Contains(page, want) {
			t.Errorf("the Overview lacks %q", want)
		}
	}
	// The order: down, connecting, phase 1 only, partly up, up, standby, disabled.
	last := -1
	for _, name := range []string{"d-down", "f-connecting", "e-p1", "c-partial", "a-up", "g-standby", "b-disabled"} {
		// The name is a link to the VPN Connection (D390).
		i := strings.Index(page, "<strong>"+name+"</strong></a>")
		if i < 0 || i < last {
			t.Errorf("%s is not in its place (at %d, after %d)", name, i, last)
		}
		last = i
	}
	for name, mark := range map[string]string{"d-down": "attn bad", "f-connecting": "attn bad", "e-p1": "attn warn", "c-partial": "attn warn"} {
		if !regexp.MustCompile(`<tr data-find="[^"]*" class="` + mark + `"><td><a href="/vpn/edit\?name=` + name + `"><strong>` + name + `</strong>`).MatchString(page) {
			t.Errorf("%s has no mark %q", name, mark)
		}
	}
	if strings.Contains(page, `class="attn bad"><td><a href="/vpn/edit?name=a-up">`) || strings.Contains(page, `class="attn warn"><td><a href="/vpn/edit?name=a-up">`) {
		t.Error("a VPN Connection that is up has a mark")
	}
	// All up: a quiet strip.
	vpns = []map[string]any{{"name": "a-up", "state": "up", "parts": 1, "parts_up": 1}, {"name": "b-up", "state": "up", "parts": 1, "parts_up": 1}}
	bgp = nil
	page = b.do("GET", "/status", nil, "").Body.String()
	if !strings.Contains(page, `<section class="health ok" role="status">`) || !strings.Contains(page, "<strong>All 2 VPN Connections are up.</strong>") {
		t.Error("the strip does not say that all is up")
	}
	// The script reloads the page, and stops while the filter is in use.
	js := b.do("GET", "/static/form.js", nil, "").Body.String()
	for _, want := range []string{"data-autoreload", "localStorage", "location.reload()"} {
		if !strings.Contains(js, want) {
			t.Errorf("form.js lacks %q", want)
		}
	}
}

// The Authentication pages show their parts on sub-tabs (D380): every part
// is in the one form all the time, so that Save sends every part; the
// address names the part that is open, and each form comes back to it.
func TestAuthenticationSubTabs(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	for path, subs := range map[string][]string{
		"/authentication/ldap":   {"server", "search", "roles", "test"},
		"/authentication/radius": {"server", "roles", "test"},
		"/authentication/tacacs": {"server", "roles", "test"},
	} {
		page := b.do("GET", path, nil, "").Body.String()
		if !strings.Contains(page, `data-subtabs>`) || !strings.Contains(page, `<a href="`+path+`" data-sub="server" aria-current="page">Server</a>`) {
			t.Errorf("%s: no sub-tabs, or Server is not the first", path)
		}
		for _, sub := range subs {
			if !strings.Contains(page, `data-sub="`+sub+`"`) {
				t.Errorf("%s: no sub-tab %s", path, sub)
			}
		}
		if strings.Contains(page, `data-sub="search"`) != (path == "/authentication/ldap") {
			t.Errorf("%s: Search is only LDAP's", path)
		}
		// Server open: its part shown, the others in the page but hidden.
		if !strings.Contains(page, `<div data-subpanel="server"><fieldset>`) || !strings.Contains(page, `<div data-subpanel="roles" hidden><fieldset>`) ||
			!strings.Contains(page, `data-subpanel="test" hidden>`) || !strings.Contains(page, `<div data-subhide="test"><div class="actions">`) {
			t.Errorf("%s: the parts are not on their sub-tabs", path)
		}
		// Role Mapping open: the form comes back to it.
		page = b.do("GET", path+"?sub=roles", nil, "").Body.String()
		if !strings.Contains(page, `<div data-subpanel="roles"><fieldset>`) || !strings.Contains(page, `<div data-subpanel="server" hidden><fieldset>`) ||
			!strings.Contains(page, `action="`+path+`?sub=roles" autocomplete="off" data-subform>`) || !strings.Contains(page, `data-sub="roles" aria-current="page"`) {
			t.Errorf("%s?sub=roles: Role Mapping is not open, or its form does not come back to it", path)
		}
		// Test open: no Save, the Test form shown and coming back to it.
		page = b.do("GET", path+"?sub=test", nil, "").Body.String()
		if !strings.Contains(page, `<form method="post" action="`+path+`?sub=test" autocomplete="off" data-subpanel="test">`) || !strings.Contains(page, `<div data-subhide="test" hidden>`) {
			t.Errorf("%s?sub=test: the Test form is not open, or Save shows", path)
		}
		// A part that is not known is Server.
		if page := b.do("GET", path+"?sub=nonsense", nil, "").Body.String(); !strings.Contains(page, `<div data-subpanel="server"><fieldset>`) {
			t.Errorf("%s?sub=nonsense: Server is not open", path)
		}
	}
	js := b.do("GET", "/static/form.js", nil, "").Body.String()
	for _, want := range []string{"data-subtabs", "data-subpanel", "data-subhide", "data-subform", "replaceState"} {
		if !strings.Contains(js, want) {
			t.Errorf("form.js lacks %q", want)
		}
	}
}

// A filter that matches no line on the tabs BGP, OSPF and BFD says so, as
// on the tab VPN Connections; the page was empty below the filter (D386).
func TestOverviewFilterMatchesNothing(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	for tab, want := range map[string]string{"bgp": "No BGP neighbor matches.", "ospf": "No OSPF neighbor matches."} {
		page := b.do("GET", "/status?tab="+tab+"&q=no-such-thing", nil, "").Body.String()
		if !strings.Contains(page, want) || !strings.Contains(page, `href="/status?tab=`+tab+`" aria-current="page"`) {
			t.Errorf("tab %s: %q is not said", tab, want)
		}
	}
}

// A Failover tunnel on standby is not up: when nothing needs action, the
// strip says how many are up and how many are on standby (D386).
func TestOverviewStandbyIsNotUp(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	b.in()
	vpns := []map[string]any{{"name": "a", "state": "up", "parts": 1, "parts_up": 1}, {"name": "b", "state": "up", "parts": 1, "parts_up": 1},
		{"name": "c", "state": "standby", "parts": 1}}
	f.more = func(method, path string, body any) (int, any, bool) {
		if path == "/api/v1/status" {
			return 200, map[string]any{"tunnels": vpns, "port_list": []map[string]any{}}, true
		}
		return 0, nil, false
	}
	page := b.do("GET", "/status", nil, "").Body.String()
	if !strings.Contains(page, `<section class="health ok" role="status">`) || !strings.Contains(page, "<strong>2 VPN Connections are up. 1 is on standby.</strong>") || strings.Contains(page, "All 3") {
		t.Error("standby is counted as up")
	}
	vpns = vpns[2:]
	if page := b.do("GET", "/status", nil, "").Body.String(); !strings.Contains(page, "<strong>The VPN Connection is on standby.</strong>") {
		t.Error("one on standby")
	}
}
