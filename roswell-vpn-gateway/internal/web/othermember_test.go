// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// In a cluster, the BGP, OSPF and Static Routes pages say in one line what
// is different on the other member, and BGP and OSPF can take the other
// member's settings (D393). Before, nothing on these pages said that the
// other member has a routing of its own.
func TestRoutingPagesSayWhatIsDifferentOnTheOtherMember(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	pages := map[string]string{"bgp": "/routing/bgp?vr=VR-01", "ospf": "/routing/ospf?vr=VR-01", "static": "/routing/vr?name=VR-01&tab=static"}
	// A gateway by itself, or members with the same routing: no line.
	for what, path := range pages {
		if strings.Contains(b.do("GET", path, nil, "").Body.String(), "Different on") {
			t.Errorf("the %s page of a gateway by itself has the line", what)
		}
	}
	const gw2 = "6a3f3c69-7b58-4281-91e5-21804272c91e"
	api.otherMembers = []map[string]any{{"uuid": gw2, "name": "roswell-gw2", "bgp": []string{"Graceful Restart", "the number of neighbors (1, and 2 here)"},
		"ospf": []string{"OSPF is set here and not there"}, "static_routes": []string{"1 route is only there"}}}
	const button = `name="action" value="copy-routing">Copy the settings and the redistribution from roswell-gw2</button>`
	for what, want := range map[string]string{
		"bgp":    "Different on <strong>roswell-gw2</strong>: Graceful Restart, the number of neighbors (1, and 2 here).",
		"ospf":   "Different on <strong>roswell-gw2</strong>: OSPF is set here and not there.",
		"static": "Different on <strong>roswell-gw2</strong>: 1 route is only there.",
	} {
		page := b.do("GET", pages[what], nil, "").Body.String()
		if !strings.Contains(page, want) {
			t.Errorf("the %s page lacks %q", what, want)
		}
		// Only BGP has settings of the other member to take here.
		if has := strings.Contains(page, button); has != (what == "bgp") {
			t.Errorf("the %s page: the copy button is there: %v", what, has)
		}
	}
	// The line is on each tab of the BGP page.
	if !strings.Contains(b.do("GET", "/routing/bgp?vr=VR-01&tab=settings", nil, "").Body.String(), "Different on <strong>roswell-gw2</strong>") {
		t.Error("the Settings tab of BGP lacks the line")
	}
	// The copy asks the API and goes back to the page.
	api.gone = ""
	w := b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"copy-routing"}, "what": {"bgp"}, "from": {gw2}}, own)
	if api.gone != `POST /api/v1/virtual-routers/VR-01/copy-routing {"from":"`+gw2+`","what":"bgp"}` || w.Code != http.StatusSeeOther ||
		w.Header().Get("Location") != "/routing/bgp?vr=VR-01&tab=neighbors&done=saved" {
		t.Errorf("the copy sent %q and went to %d %s", api.gone, w.Code, w.Header().Get("Location"))
	}
	// Only the number of neighbors is different: nothing to copy.
	api.otherMembers[0]["bgp"] = []string{"the number of neighbors (1, and 2 here)"}
	if strings.Contains(b.do("GET", pages["bgp"], nil, "").Body.String(), button) {
		t.Error("the copy button is there with nothing to copy")
	}
	// An account that cannot change the configuration sees the line and no button.
	api.otherMembers[0]["bgp"] = []string{"Graceful Restart"}
	api.role = "read-only"
	if page := b.do("GET", pages["bgp"], nil, "").Body.String(); !strings.Contains(page, "Different on <strong>roswell-gw2</strong>: Graceful Restart.") || strings.Contains(page, button) {
		t.Error("a read-only account does not see the line, or gets the button")
	}
}
