// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"strings"
	"testing"
)

// On the Overview, the name on a line leads to the page of that thing
// (D390): before, only the button "Manage" was a link, to a list where the
// admin had to find the line again.
func TestOverviewNamesAreLinks(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	for tab, wants := range map[string][]string{
		"vpn":  {`<a href="/vpn/edit?name=site-b"><strong>site-b</strong></a>`},
		"bgp":  {`<a href="/routing/bgp/status?vr=VR-01&amp;neighbor=169.254.1.2"><code>169.254.1.2</code></a>`},
		"ospf": {`<a href="/routing/ospf/status?vr=VR-01"><code>10.203.10.1</code></a>`},
		// one name for the button of every tab
		"bfd":        {`<h2>BFD sessions</h2><a class="button small quiet" href="/routing">Manage</a>`},
		"interfaces": {`<a href="/interfaces/edit?port=enX0"><code>enX0</code></a>`},
	} {
		body := b.do("GET", "/status?tab="+tab, nil, "").Body.String()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("the tab %s lacks %q", tab, want)
			}
		}
	}
	// An account that may not change the configuration gets no link to a
	// form (D154); the status pages are open to it.
	api.role = "read-only"
	if body := b.do("GET", "/status?tab=interfaces", nil, "").Body.String(); strings.Contains(body, `href="/interfaces/edit?port=`) || !strings.Contains(body, "<code>enX0</code>") {
		t.Error("the role read-only gets a link to the form of an interface, or no name")
	}
	if body := b.do("GET", "/status?tab=bgp", nil, "").Body.String(); !strings.Contains(body, `href="/routing/bgp/status?vr=VR-01&amp;neighbor=169.254.1.2"`) {
		t.Error("the role read-only gets no link to the status of a BGP neighbor")
	}
}

// A Virtual Router that has no BGP yet opens its BGP page on the settings,
// where the Local AS is: BGP cannot run without it (D390). One that has
// BGP opens on its neighbors, as before.
func TestANewBGPOpensOnItsSettings(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	api.newVR = "VR-02"
	if body := b.do("GET", "/routing/bgp?vr=VR-02", nil, "").Body.String(); !strings.Contains(body, `tab=settings" aria-current="page">Settings</a>`) || !strings.Contains(body, `name="asn"`) {
		t.Error("the BGP page of a Virtual Router without BGP does not open on Settings")
	}
	// A tab that is asked for is the tab that opens.
	if body := b.do("GET", "/routing/bgp?vr=VR-02&tab=neighbors", nil, "").Body.String(); !strings.Contains(body, `tab=neighbors" aria-current="page">Neighbors`) {
		t.Error("the Neighbors tab of a new BGP does not open when it is asked for")
	}
	api.newVR = ""
	if body := b.do("GET", "/routing/bgp?vr=VR-01", nil, "").Body.String(); !strings.Contains(body, `tab=neighbors" aria-current="page">Neighbors`) {
		t.Error("the BGP page of a Virtual Router with BGP does not open on Neighbors")
	}
}
