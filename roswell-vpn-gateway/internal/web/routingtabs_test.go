// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"strings"
	"testing"
)

// The pages of BGP and OSPF keep the bar of their Virtual Router, with BGP
// or OSPF as the tab that is open, and show their own parts as a second
// row with Status first (D391): before, each opened a page with another
// bar, and Status a third bar whose way back was named "Configuration".
func TestRoutingPagesKeepTheBarOfTheVirtualRouter(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	get := func(path string) string { return b.do("GET", path, nil, "").Body.String() }
	const vrBar = `<nav class="tabs" aria-label="Parts of VR-01">`
	for path, wants := range map[string][]string{
		"/routing/vr?name=VR-01&tab=static": {vrBar, `tab=static" aria-current="page">Static Routes`, `<a href="/routing/bgp?vr=VR-01">BGP`},
		"/routing/bgp?vr=VR-01": {vrBar, `<a href="/routing/bgp?vr=VR-01" aria-current="page">BGP`, `<nav class="tabs subtabs" aria-label="Parts of BGP">`,
			`<a href="/routing/bgp/status?vr=VR-01">Status</a>`, `tab=neighbors" aria-current="page">Neighbors`},
		"/routing/bgp/status?vr=VR-01": {vrBar, `<a href="/routing/bgp?vr=VR-01" aria-current="page">BGP`, `<nav class="tabs subtabs" aria-label="Parts of BGP">`,
			`<a href="/routing/bgp/status?vr=VR-01" aria-current="page">Status</a>`, `<nav class="tabs subtabs" aria-label="Parts of the BGP status">`, `tab=peers" aria-current="page">Peers`},
		"/routing/bgp/status?vr=VR-01&neighbor=169.254.1.2": {vrBar, `<a href="/routing/bgp?vr=VR-01" aria-current="page">BGP`, `<a href="/routing/bgp/status?vr=VR-01" aria-current="page">Status</a>`,
			`aria-label="Parts of the peer's status"`},
		"/routing/ospf?vr=VR-01": {vrBar, `<a href="/routing/ospf?vr=VR-01" aria-current="page">OSPF`, `<nav class="tabs subtabs" aria-label="Parts of OSPF">`,
			`<a href="/routing/ospf/status?vr=VR-01">Status</a>`, `tab=interfaces" aria-current="page">Interfaces`},
		"/routing/ospf/status?vr=VR-01": {vrBar, `<a href="/routing/ospf?vr=VR-01" aria-current="page">OSPF`, `<a href="/routing/ospf/status?vr=VR-01" aria-current="page">Status</a>`,
			`<nav class="tabs subtabs" aria-label="Parts of the OSPF status">`},
	} {
		body := get(path)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
		if strings.Contains(body, ">Configuration</a>") {
			t.Errorf("%s still has the way back named Configuration", path)
		}
	}
	// Status is the first part of the row.
	for _, path := range []string{"/routing/bgp?vr=VR-01", "/routing/ospf?vr=VR-01"} {
		body := get(path)
		_, row, _ := strings.Cut(body, `<nav class="tabs subtabs" aria-label="Parts of `)
		if i, j := strings.Index(row, ">Status</a>"), strings.Index(row, ">Settings</a>"); i < 0 || j < i {
			t.Errorf("%s: Status is not the first part of the row", path)
		}
	}
}
