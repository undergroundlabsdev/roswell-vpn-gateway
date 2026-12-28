// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The page side of the faults that the structure review of 2026-12-28 found
// (D389).

// The number of a static route is the administrative distance, and the page
// names it so, with its range and default.
func TestStaticRouteDistanceIsNamedOnThePage(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	page := b.do("GET", "/routing/vr?name=VR-01&tab=static", nil, "").Body.String()
	for _, want := range []string{"<th>Administrative Distance</th>", `<label>Administrative Distance<input name="metric"`, "The route with the lower distance wins. The range is 1 to 255. The default is 10."} {
		if !strings.Contains(page, want) {
			t.Errorf("the Static Routes tab lacks %q", want)
		}
	}
	for _, not := range []string{"<th>Metric</th>", "<label>Metric<input"} {
		if strings.Contains(page, not) {
			t.Errorf("the Static Routes tab still has %q", not)
		}
	}
}

// An OSPF interface says Default, Passive or Active: with the instance's
// "Passive by Default", only Active makes it speak OSPF.
func TestOSPFInterfacePassiveChoice(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/routing/ospf/interface?vr=VR-01&new=1", nil, "").Body.String()
	for _, want := range []string{`<select id="passive" name="passive">`, `<option value="" selected>Default</option>`, `<option value="passive">Passive</option>`, `<option value="active">Active</option>`,
		"Passive by Default"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of an OSPF interface lacks %q", want)
		}
	}
	if strings.Contains(page, `type="checkbox" name="passive"`) {
		t.Error("Passive is still a check box, which cannot say Active")
	}
	for choice, sent := range map[string]string{"": `"passive":null`, "passive": `"passive":true`, "active": `"passive":false`} {
		api.gone = ""
		b.do("POST", "/routing/ospf/interface", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"save"}, "new": {"1"}, "interface": {"LO-0001"}, "family_ipv4": {"1"}, "passive": {choice}}, own)
		if !strings.Contains(api.gone, `"interface":"LO-0001"`) || !strings.Contains(api.gone, sent) {
			t.Errorf("the choice %q: sent lacks %s:\n%s", choice, sent, api.gone)
		}
	}
}

// A Tunnel Interface has the tab Advanced with its MTU, as an Ethernet
// interface has.
func TestTunnelInterfaceAdvancedTabHasTheMTU(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/interfaces/tunnel/edit?id=2&tab=advanced", nil, "").Body.String()
	for _, want := range []string{`data-tab="advanced" formnovalidate aria-current="page">Advanced</button>`, `<div class="panel" data-panel="advanced">`,
		`name="mtu" type="text" inputmode="numeric" value="1380"`, "If this is empty, the MTU is 1400."} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of TUN-0002 lacks %q", want)
		}
	}
	// A new one has the field too, empty.
	if add := b.do("GET", "/interfaces/tunnel/add", nil, "").Body.String(); !strings.Contains(add, `name="mtu" type="text" inputmode="numeric" value=""`) {
		t.Error("the Add Tunnel Interface page has no MTU field")
	}
	for typed, sent := range map[string]string{"1300": `"mtu":1300`, "": `"mtu":0`} {
		w := b.do("POST", "/tunnels", url.Values{"csrf": {csrf}, "action": {"save"}, "id": {"2"}, "virtual_router": {"VR-01"}, "mtu": {typed}}, own)
		if w.Header().Get("Location") != "/interfaces/tunnel?done=saved" || !strings.Contains(api.goneBody, sent) {
			t.Errorf("MTU %q: to %q, sent %s", typed, w.Header().Get("Location"), api.goneBody)
		}
	}
	// What is typed and is not a number is said, and nothing is sent.
	api.goneBody = ""
	w := b.do("POST", "/tunnels", url.Values{"csrf": {csrf}, "action": {"save"}, "id": {"2"}, "virtual_router": {"VR-01"}, "mtu": {"big"}}, own)
	if w.Code != http.StatusOK || api.goneBody != "" || !strings.Contains(w.Body.String(), "The MTU must be a number") {
		t.Errorf("an MTU that is no number: %d, sent %q", w.Code, api.goneBody)
	}
}

// The time zone is on the tab Date and Time of Management: before, only the
// setup wizard could set it.
func TestTimeZoneOnTheDateAndTimeTab(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/management/time", nil, "").Body.String()
	for _, want := range []string{`<a href="/management/time" aria-current="page">Date and Time</a>`, `<select id="tz" name="time_zone" data-noseg>`,
		// nothing is set here yet: the zone that the gateway has is the one selected
		`<option selected>America/New_York</option>`, `<option>Europe/Berlin</option>`, "The time zone of the gateway is now America/New_York."} {
		if !strings.Contains(page, want) {
			t.Errorf("the Date and Time tab lacks %q", want)
		}
	}
	b.do("POST", "/management/time", url.Values{"csrf": {csrf}, "time": {"default"}, "time_zone": {"Europe/Berlin"}}, own)
	if want := `PUT /api/v1/system {"no_time_servers":false,"part":"time","time_servers":[],"time_zone":"Europe/Berlin"}`; strings.TrimSpace(api.gone) != want {
		t.Errorf("sent %s\nwant %s", api.gone, want)
	}
	// The pages with a schedule name the zone of the time that they ask for.
	for _, path := range []string{"/maintenance/updates", "/system/backups"} {
		if body := b.do("GET", path, nil, "").Body.String(); !strings.Contains(body, "Use HH:MM in the time zone of the gateway") {
			t.Errorf("%s does not name the time zone of its time", path)
		}
	}
}
