// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// alertsBackend is configBackend that also answers OpAlerts as vgwd does.
func alertsBackend(e *env) *[]control.Request {
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op != control.OpAlerts {
			return inner(r)
		}
		*asked = append(*asked, r)
		switch r.Sub {
		case "status":
			return &control.Response{OK: true, Text: `[{"id":2,"event":"vpn","gateway":"gw1","object":"site-b","state":"down","time":"2026-12-23T14:05:00Z","text":"VPN Connection site-b is down on gw1.","results":[{"channel":"email","tries":3,"error":"connection refused"}]}]`}, nil
		case "test":
			return &control.Response{Error: "the test alert was not sent by email: connection refused", Text: `[{"channel":"email","tries":1,"error":"connection refused"},{"channel":"webhook","tries":1}]`}, nil
		}
		return &control.Response{Error: "no"}, nil
	}
	return asked
}

func lastLoad(asked *[]control.Request) string {
	for i := len(*asked) - 1; i >= 0; i-- {
		if (*asked)[i].Op == control.OpLoad {
			return (*asked)[i].Text
		}
	}
	return ""
}

// Alerts through the API (D375): an admin saves the settings into the
// candidate; every role that reads the configuration reads them, the two
// secrets as the placeholder; the placeholder keeps a secret for the place
// it was typed for only; an admin sends a test alert.
func TestAlertsAPI(t *testing.T) {
	e := setup(t)
	asked := alertsBackend(e)
	e.create("alice", accounts.RoleAdmin)
	e.create("ro", accounts.RoleReadOnly)
	tok, _ := e.loginFully("alice")
	in := map[string]any{"enabled": true,
		"email":      map[string]any{"server": "mail.lab.test", "user": "roswell", "password": "the-mail-password", "from": "gw@lab.test", "to": []string{"noc@lab.test"}},
		"webhook":    map[string]any{"url": "https://hooks.lab.test/x", "secret": "a-webhook-secret-of-24-chars"},
		"events_off": []string{"updates"}}
	if code, out := e.call(webUID, "PUT", "/api/v1/alerts", tok, in); code != 200 || out["saved"] != true {
		t.Fatalf("save: %d %v", code, out)
	}
	text := lastLoad(asked)
	for _, want := range []string{"alerts:", "server: mail.lab.test", "password: the-mail-password", "secret: a-webhook-secret-of-24-chars", "- updates"} {
		if !strings.Contains(text, want) {
			t.Errorf("vgwd was not given %q:\n%s", want, text)
		}
	}
	rtok, _ := e.loginFully("ro")
	if code, _ := e.call(webUID, "PUT", "/api/v1/alerts", rtok, in); code != http.StatusForbidden {
		t.Errorf("read-only saved: %d", code)
	}
	code, out := e.call(webUID, "GET", "/api/v1/alerts", rtok, nil)
	b, _ := json.Marshal(out)
	if code != 200 || strings.Contains(string(b), "the-mail-password") || strings.Contains(string(b), "a-webhook-secret") ||
		!strings.Contains(string(b), `"password":"********"`) || !strings.Contains(string(b), `"secret":"********"`) {
		t.Fatalf("read: %d %s", code, b)
	}
	for _, want := range []string{`"events":["vpn","cluster","expiry","updates","restart","update_failed","watchdog"]`, `"sent":[{`, `"id":2`, `"error":"connection refused"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the answer lacks %s: %s", want, b)
		}
	}
	// The placeholders back, one change elsewhere: the secrets stay.
	in["email"].(map[string]any)["password"] = config.Redacted
	in["webhook"].(map[string]any)["secret"] = config.Redacted
	in["events_off"] = []string{}
	if code, out := e.call(webUID, "PUT", "/api/v1/alerts", tok, in); code != 200 || out["saved"] != true {
		t.Fatalf("save again: %d %v", code, out)
	}
	if text := lastLoad(asked); !strings.Contains(text, "password: the-mail-password") || !strings.Contains(text, "secret: a-webhook-secret-of-24-chars") || strings.Contains(text, "events_off") {
		t.Errorf("not kept:\n%s", text)
	}
	// Another server with the placeholder: the password does not go there.
	in["email"].(map[string]any)["server"] = "mail.other.test"
	if code, out := e.call(webUID, "PUT", "/api/v1/alerts", tok, in); code != 200 || out["saved"] != false || !strings.Contains(strings.Join(strs(out["problems"]), " "), "type the password of the mail account") {
		t.Errorf("another server: %d %v", code, out)
	}
	// A test alert: an admin's, with who asked; a read-only account's never.
	if code, _ := e.call(webUID, "POST", "/api/v1/alerts/test", rtok, nil); code != http.StatusForbidden {
		t.Errorf("read-only test: %d", code)
	}
	code, out = e.call(webUID, "POST", "/api/v1/alerts/test", tok, nil)
	if code != 200 || out["ok"] != false || !strings.Contains(out["message"].(string), "connection refused") || out["results"] == nil {
		t.Errorf("test: %d %v", code, out)
	}
	if r := (*asked)[len(*asked)-1]; r.Op != control.OpAlerts || r.Sub != "test" || r.By != "alice" {
		t.Errorf("vgwd was asked %+v", r)
	}
	// Nothing at all: no alerts key.
	if code, out := e.call(webUID, "PUT", "/api/v1/alerts", tok, map[string]any{"enabled": false}); code != 200 || out["saved"] != true || strings.Contains(lastLoad(asked), "alerts:") {
		t.Errorf("nothing: %d %v\n%s", code, out, lastLoad(asked))
	}
}

func strs(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// The Monitored check box of a VPN Connection goes through the API; a
// client that does not send it leaves it as it is.
func TestMonitoredThroughTheAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	c, err := config.Parse([]byte(stored))
	if err != nil {
		t.Fatal(err)
	}
	v := fromConfig(&c.VPNConnections[0])
	if v.Monitored == nil || *v.Monitored {
		t.Fatalf("out: %v", v.Monitored)
	}
	on := true
	v.Monitored = &on
	if code, out := e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, v); code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if !strings.Contains(lastLoad(asked), "monitored: true") {
		t.Errorf("not monitored:\n%s", lastLoad(asked))
	}
	var body map[string]any
	b, _ := json.Marshal(v)
	_ = json.Unmarshal(b, &body)
	delete(body, "monitored")
	body["comment"] = "from a client of before"
	if code, out := e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, body); code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if text := lastLoad(asked); !strings.Contains(text, "monitored: true") || !strings.Contains(text, "from a client of before") {
		t.Errorf("a client of before dropped it:\n%s", text)
	}
	code, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
	if b, _ := json.Marshal(out); code != 200 || !strings.Contains(string(b), `"monitored":true`) {
		t.Errorf("%d %s", code, b)
	}
}
