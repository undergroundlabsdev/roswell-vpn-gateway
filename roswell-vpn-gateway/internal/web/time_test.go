// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Management, Time Servers (D372): one choice of three, ntp.org, the
// admin's own servers in one field each, or off; and what the clock
// follows now.
func TestTimeServersTab(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()

	// Nothing set: ntp.org is the choice, the three fields are empty.
	body := b.do("GET", "/management/time", nil, "").Body.String()
	for _, want := range []string{`<a href="/management/time" aria-current="page">Date and Time</a>`,
		`<input type="radio" name="time" value="default" checked`, `ntp.org (pool.ntp.org)`,
		`<input type="radio" name="time" value="servers"`, `<input type="radio" name="time" value="off"`,
		`<label for="time1">Primary time server</label>`, `<input id="time1" name="time_server" type="text" value=""`,
		`<label for="time2">Secondary time server</label>`, `<label for="time3">Third time server</label>`,
		"The clock follows the time server 192.0.2.123."} {
		if !strings.Contains(body, want) {
			t.Errorf("the time tab lacks %q", want)
		}
	}
	if !strings.Contains(b.do("GET", "/management/names", nil, "").Body.String(), `href="/management/time"`) {
		t.Error("the other tabs do not lead to the time tab")
	}

	// Each choice sends its part, and only what belongs to it.
	for _, c := range []struct {
		form url.Values
		want string
	}{
		{url.Values{"time": {"default"}, "time_server": {"ntp.example.com", "", ""}}, `{"no_time_servers":false,"part":"time","time_servers":[]}`},
		{url.Values{"time": {"servers"}, "time_server": {" ntp1.example.com ", "", "192.0.2.123"}}, `{"no_time_servers":false,"part":"time","time_servers":["ntp1.example.com","192.0.2.123"]}`},
		{url.Values{"time": {"off"}, "time_server": {"ntp1.example.com", "", ""}}, `{"no_time_servers":true,"part":"time","time_servers":[]}`},
	} {
		c.form.Set("csrf", csrf)
		w := b.do("POST", "/management/time", c.form, own)
		if w.Code != http.StatusOK || strings.TrimSpace(api.gone) != "PUT /api/v1/system "+c.want {
			t.Errorf("%v: %d sent:\n%s", c.form, w.Code, api.gone)
		}
		if !strings.Contains(w.Body.String(), "It takes effect when you commit.") {
			t.Errorf("%v: no notice", c.form)
		}
	}
	// "These time servers" with no server is not a choice.
	w := b.do("POST", "/management/time", url.Values{"csrf": {csrf}, "time": {"servers"}, "time_server": {"", "", ""}}, own)
	if !strings.Contains(w.Body.String(), "Type at least one time server") {
		t.Errorf("no server: %s", api.gone)
	}

	// Servers set: that choice, with the fields filled.
	api.timeServers = []string{"ntp1.example.com", "192.0.2.123"}
	body = b.do("GET", "/management/time", nil, "").Body.String()
	for _, want := range []string{`<input type="radio" name="time" value="servers" checked`,
		`<input id="time1" name="time_server" type="text" value="ntp1.example.com"`, `<input id="time2" name="time_server" type="text" value="192.0.2.123"`,
		`<input id="time3" name="time_server" type="text" value=""`} {
		if !strings.Contains(body, want) {
			t.Errorf("servers set: the tab lacks %q", want)
		}
	}
	if strings.Contains(body, `value="default" checked`) {
		t.Error("servers set: ntp.org is selected")
	}
	// Off.
	api.timeServers, api.noTime = nil, true
	if body = b.do("GET", "/management/time", nil, "").Body.String(); !strings.Contains(body, `<input type="radio" name="time" value="off" checked`) {
		t.Error("off is not selected")
	}
	// The servers of an earlier setup, still in use: said so, and shown
	// as the servers to keep.
	api.noTime, api.timeFromSetup = false, []string{"172.31.10.123"}
	body = b.do("GET", "/management/time", nil, "").Body.String()
	for _, want := range []string{"The setup wizard of an earlier release set the time servers 172.31.10.123.",
		`<input type="radio" name="time" value="servers" checked`, `<input id="time1" name="time_server" type="text" value="172.31.10.123"`} {
		if !strings.Contains(body, want) {
			t.Errorf("earlier setup: the tab lacks %q", want)
		}
	}
	// ntp.org in place of them: nothing set would keep them, so the pool
	// is named.
	w = b.do("POST", "/management/time", url.Values{"csrf": {csrf}, "time": {"default"}, "from_setup": {"1"}, "time_server": {"172.31.10.123", "", ""}}, own)
	if want := `PUT /api/v1/system {"no_time_servers":false,"part":"time","time_servers":["pool.ntp.org"]}`; w.Code != http.StatusOK || strings.TrimSpace(api.gone) != want {
		t.Errorf("%d sent:\n%s", w.Code, api.gone)
	}
}
