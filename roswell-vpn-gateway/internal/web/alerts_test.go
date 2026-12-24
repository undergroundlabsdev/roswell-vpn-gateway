// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// alertsAPI answers the API of the alerts (D375) and leaves the rest to
// fakeAPI.
type alertsAPI struct {
	*fakeAPI
	settings map[string]any
	sent     string // what was sent, as JSON
	tested   bool
}

func (a *alertsAPI) Do(method, path, token string, body, out any) (int, error) {
	set := func(v any) (int, error) {
		b, _ := json.Marshal(v)
		_ = json.Unmarshal(b, out)
		return http.StatusOK, nil
	}
	switch {
	case path == "/api/v1/alerts" && method == "GET":
		return set(map[string]any{"alerts": a.settings, "running": true, "events": []string{"vpn", "cluster", "expiry", "updates", "restart", "update_failed", "watchdog"},
			"monitored": []string{"site-b"}, "trusted_cas": []string{"mail-ca"},
			"sent": []map[string]any{{"id": 2, "event": "vpn", "gateway": "gw1", "object": "site-b", "state": "down", "time": "2026-12-23T14:05:00Z",
				"text": "VPN Connection site-b is down on gw1.", "results": []map[string]any{{"channel": "email", "tries": 3, "error": "connection refused"}, {"channel": "webhook", "tries": 1}}}}})
	case path == "/api/v1/alerts":
		b, _ := json.Marshal(body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		b, _ = json.Marshal(m)
		a.sent = string(b)
		return set(map[string]any{"saved": true, "problems": []string{}})
	case path == "/api/v1/alerts/test":
		a.tested = true
		return set(map[string]any{"ok": false, "message": "the test alert was not sent by email: connection refused",
			"results": []map[string]any{{"channel": "email", "tries": 1, "error": "connection refused"}, {"channel": "webhook", "tries": 1}}})
	}
	return a.fakeAPI.Do(method, path, token, body, out)
}

func newAlertsBrowser(t *testing.T) (*browser, *alertsAPI) {
	t.Helper()
	b, f, _ := newBrowser(t, true)
	a := &alertsAPI{fakeAPI: f}
	s, err := New(a)
	if err != nil {
		t.Fatal(err)
	}
	b.h = s.Handler()
	return b, a
}

// Management › Alerts (D375): the settings, one field for each value; the
// stored secrets are never shown and an empty field keeps them; every
// event on by default; a test alert; the alerts that were sent.
func TestAlertsTab(t *testing.T) {
	b, api := newAlertsBrowser(t)
	csrf := b.in()
	api.settings = map[string]any{"enabled": true, "events_off": []string{"updates"},
		"email":   map[string]any{"server": "mail.lab.test", "user": "roswell", "password": "********", "from": "gw@lab.test", "to": []string{"noc@lab.test", "ops@lab.test"}},
		"webhook": map[string]any{"url": "https://hooks.lab.test/x", "secret": "********"}}
	body := b.do("GET", "/management/alerts", nil, "").Body.String()
	for _, want := range []string{`<a class="leaf" href="/management/alerts" aria-current="page">Alerts</a>`, "<h1>Alerts</h1>",
		`id="email_server" name="email_server" type="text"`, `value="mail.lab.test"`, `<option value="starttls" selected>STARTTLS (recommended)</option>`,
		`id="email_password" name="email_password" type="password"`, "A password is stored. Leave the field empty to keep it.",
		`id="recipient1" name="recipient" type="email"`, `value="noc@lab.test"`, `value="ops@lab.test"`, `id="recipient5" name="recipient"`,
		`<input id="webhook_url" name="webhook_url"`, "A secret is stored.", "X-Roswell-Signature-256",
		`<input type="checkbox" name="event" value="vpn" checked`, `<input type="checkbox" name="event" value="updates">`,
		"Send a Test Alert", "VPN Connection site-b is down on gw1.", "connection refused", "Monitored VPN Connections: site-b."} {
		if !strings.Contains(body, want) {
			t.Errorf("the tab lacks %q", want)
		}
	}
	if strings.Contains(body, "********") {
		t.Error("a placeholder is shown in a field")
	}
	if !strings.Contains(b.do("GET", "/management/syslog", nil, "").Body.String(), `href="/management/alerts"`) {
		t.Error("the other tabs do not lead to the alerts tab")
	}

	// Saved: empty secret fields keep the stored ones; the unchecked event
	// is off; empty recipient fields are left out.
	form := url.Values{"csrf": {csrf}, "action": {"save"}, "enabled": {"1"}, "email_server": {" mail.lab.test "}, "email_port": {""}, "email_security": {"tls"},
		"email_trusted_ca": {"mail-ca"}, "email_user": {"roswell"}, "email_password": {""}, "email_from": {"gw@lab.test"},
		"recipient": {"noc@lab.test", "", " ops@lab.test", "", ""}, "webhook_url": {"https://hooks.lab.test/x"}, "webhook_secret": {""},
		"event": {"vpn", "cluster", "expiry", "restart", "update_failed", "watchdog"}, "all_updates": {"1"}}
	w := b.do("POST", "/management/alerts", form, own)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	want := `{"all_updates":true,"email":{"from":"gw@lab.test","password":"********","security":"tls","server":"mail.lab.test","to":["noc@lab.test","ops@lab.test"],"trusted_ca":"mail-ca","user":"roswell"},"enabled":true,"events_off":["updates"],"webhook":{"secret":"********","url":"https://hooks.lab.test/x"}}`
	if api.sent != want {
		t.Errorf("sent\n%s\nwant\n%s", api.sent, want)
	}
	// No server and no URL: neither way; a new secret replaces, "remove"
	// drops it; no login drops the password.
	form.Set("email_server", "")
	form.Set("webhook_secret", "")
	form.Set("webhook_remove_secret", "1")
	form.Del("all_updates")
	form["event"] = []string{"vpn", "cluster", "expiry", "updates", "restart", "update_failed", "watchdog"}
	b.do("POST", "/management/alerts", form, own)
	if want := `{"enabled":true,"webhook":{"url":"https://hooks.lab.test/x"}}`; api.sent != want {
		t.Errorf("sent\n%s\nwant\n%s", api.sent, want)
	}
	form.Set("email_server", "mail.lab.test")
	form.Set("email_user", "")
	b.do("POST", "/management/alerts", form, own)
	if strings.Contains(api.sent, "password") {
		t.Errorf("a password without a login: %s", api.sent)
	}

	// A test alert: what each way did.
	w = b.do("POST", "/management/alerts", url.Values{"csrf": {csrf}, "action": {"test"}}, own)
	if !api.tested || !strings.Contains(w.Body.String(), "The test alert was not sent by email: connection refused") || !strings.Contains(w.Body.String(), "The gateway sent the test alert by webhook.") {
		t.Errorf("test: %v\n%s", api.tested, w.Body.String())
	}

	// A read-only account sees the settings and cannot change them.
	api.role = "readonly"
	body = b.do("GET", "/management/alerts", nil, "").Body.String()
	if strings.Contains(body, `value="save"`) || strings.Contains(body, `value="test"`) {
		t.Error("a read-only account gets the buttons")
	}
}

// The Monitored check box on the General tab of a VPN Connection, and its
// mark in the list (D375).
func TestMonitoredCheckBox(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	api.conns = []map[string]any{{"name": "site-b", "enabled": true, "monitored": true, "outside_interface": "OUT-0001", "local_address": "192.0.2.9",
		"peer_address": "192.0.2.3", "local_auth": "psk", "peer_auth": "psk", "psk": "********", "ike_profile": "p1-default",
		"ipsec_profile": "p2-default", "tunnel_interface": "TUN-0001", "proxy_id_family": "ipv4", "negotiation": "initiate",
		"proxy_id_local": []string{}, "proxy_id_remote": []string{}}}
	csrf := b.in()
	if list := b.do("GET", "/vpn", nil, "").Body.String(); !strings.Contains(list, `title="Monitored: an alert goes out when it goes down and when it comes up"`) {
		t.Errorf("the list has no mark:\n%s", list)
	}
	form := b.do("GET", "/vpn/edit?name=site-b", nil, "").Body.String()
	if !strings.Contains(form, `<input id="monitored" name="monitored" type="checkbox" value="1" checked>`) || !strings.Contains(form, `<a href="/management/alerts">`) {
		t.Errorf("the form lacks the check box:\n%s", form)
	}
	// The check box is on a tab of its own, Alerting, after NAT and before
	// Tags (D379), and not on General.
	alerting := regexp.MustCompile(`<button type="submit" name="action" value="tab-alerting" data-tab="alerting" formnovalidate>Alerting <span class="count">on</span></button>`)
	if !alerting.MatchString(form) || strings.Index(form, `value="tab-nat"`) > strings.Index(form, `value="tab-alerting"`) || strings.Index(form, `value="tab-alerting"`) > strings.Index(form, `value="tab-tags"`) {
		t.Error("the form has no Alerting tab between NAT and Tags")
	}
	panel, general, check := strings.Index(form, `data-panel="alerting"`), strings.Index(form, `data-panel="general"`), strings.Index(form, `id="monitored"`)
	if panel < 0 || check < panel || (general < check && general > panel) || strings.Index(form, `data-panel="tags"`) < check {
		t.Errorf("the check box is not on the Alerting tab: general %d, alerting %d, check box %d", general, panel, check)
	}
	if page := b.do("GET", "/vpn/edit?name=site-b&tab=alerting", nil, "").Body.String(); !strings.Contains(page, `data-tab="alerting" formnovalidate aria-current="page">Alerting`) {
		t.Error("the address of the Alerting tab does not open it")
	}
	if !strings.Contains(b.do("GET", "/vpn/edit", nil, "").Body.String(), `<input id="monitored" name="monitored" type="checkbox" value="1">`) {
		t.Error("a new VPN Connection is monitored")
	}
	vals := url.Values{"csrf": {csrf}, "name": {"site-b"}, "enabled": {"1"}, "outside_interface": {"OUT-0001"},
		"local_address": {"192.0.2.9"}, "peer_addresses": {"192.0.2.3"}, "auth_mode": {"psk"},
		"ike_profile": {"p1-default"}, "ipsec_profile": {"p2-default"}, "tunnel_interface": {"TUN-0001"}, "proxy_id_family": {"ipv4"},
		"negotiation": {"initiate"}, "action": {"save"}}
	b.do("POST", "/vpn/edit", vals, own)
	if api.put["monitored"] != false {
		t.Errorf("unchecked: %v", api.put["monitored"])
	}
	vals.Set("monitored", "1")
	b.do("POST", "/vpn/edit", vals, own)
	if api.put["monitored"] != true {
		t.Errorf("checked: %v", api.put["monitored"])
	}
}
