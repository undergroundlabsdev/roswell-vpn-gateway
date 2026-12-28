// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/url"
	"strings"
	"testing"
)

// A static route can be changed, its comment is on the page, and the page
// says which of two routes to one destination is the backup (D393): before,
// a route could only be deleted and added again, and its comment was only
// in the configuration text.
func TestStaticRoutesCanBeChanged(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/routing/vr?name=VR-01&tab=static", nil, "").Body.String()
	for _, want := range []string{"<th>Comment</th>", `<a class="button small quiet" href="/routing/vr?name=VR-01&amp;tab=static&amp;edit=0">Edit</a>`, `name="comment"`,
		"If two routes go to one destination, the gateway uses the route with the lower administrative distance. The other route is the backup"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Static Routes tab lacks %q", want)
		}
	}
	// Edit opens the form with the route in it.
	page = b.do("GET", "/routing/vr?name=VR-01&tab=static&edit=0", nil, "").Body.String()
	for _, want := range []string{"Change the route to 10.9.0.0/16", `<input type="hidden" name="index" value="0">`, `name="destination" type="text" spellcheck="false" required value="10.9.0.0/16"`,
		`<option selected>TUN-0001</option>`, `name="action" value="route-save">Save</button>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the form of a route lacks %q", want)
		}
	}
	// Save changes that route and no other.
	api.gone = ""
	b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"route-save"}, "index": {"0"}, "destination": {"10.9.0.0/16"}, "next_hop": {"interface"},
		"interface": {"TUN-0001"}, "metric": {"50"}, "comment": {"main site"}}, own)
	if !strings.Contains(api.gone, `{"destination":"10.9.0.0/16","next_hop":"interface","gateway":"","interface":"TUN-0001","metric":50,"comment":"main site"}`) ||
		strings.Count(api.gone, `"destination"`) != 2 {
		t.Errorf("the change of a route sent:\n%s", api.gone)
	}
	// A new route has a comment too.
	b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"route-add"}, "destination": {"10.7.0.0/16"}, "next_hop": {"discard"}, "comment": {"not routed here"}}, own)
	if !strings.Contains(api.gone, `"destination":"10.7.0.0/16","next_hop":"discard","gateway":"","interface":"","metric":0,"comment":"not routed here"`) {
		t.Errorf("a new route sent:\n%s", api.gone)
	}
	// A route that is not there: said, and nothing is sent.
	api.gone = ""
	if body := b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"route-save"}, "index": {"9"}, "destination": {"10.9.0.0/16"}}, own).Body.String(); api.gone != "" ||
		!strings.Contains(body, "That route is not in the configuration now.") {
		t.Errorf("a change of a route that is not there sent %q", api.gone)
	}
	// Of two routes to one destination, the one with the higher distance is the backup.
	vr := netVR{StaticRoutes: []netRoute{{Destination: "10.208.0.0/24", Interface: "TUN-0007"}, {Destination: "10.208.0.0/24", Interface: "TUN-0009", Metric: 200},
		{Destination: "192.168.103.0/24", Interface: "TUN-0002", Metric: 200}}}
	if vr.RouteBackup(0) || !vr.RouteBackup(1) || vr.RouteBackup(2) {
		t.Errorf("the backup marks: %v %v %v", vr.RouteBackup(0), vr.RouteBackup(1), vr.RouteBackup(2))
	}
}
