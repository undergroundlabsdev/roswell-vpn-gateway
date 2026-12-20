// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

const radiusOn = "admin_authentication:\n  radius:\n    enabled: true\n    servers:\n      - radius.lab.test\n    secret: ten-chars!\n    roles:\n      - value: \"15\"\n        role: superuser\n"

// F25 (D361): while logins go to a RADIUS server, an admin cannot point
// the gateway's requests at another host, on the Management pages or in
// the raw editor; a superuser can, and an admin can when no such server is
// asked.
func TestAnAdminDoesNotSteerTheLogins(t *testing.T) {
	e := setup(t)
	configBackend(e)
	e.s.Backend(control.Request{Op: control.OpLoad, Text: "schema_version: 2\ngateways:\n  - uuid: 11111111-1111-4111-8111-111111111111\n    name: gw1\n"})
	e.create("alice", accounts.RoleAdmin)
	e.create("root2", accounts.RoleSuperuser)
	atok, _ := e.loginFully("alice")
	stok, _ := e.loginFully("root2")
	routes := map[string]any{"part": "routes", "gateways": []string{"192.0.2.1"}, "static_routes": []any{map[string]string{"destination": "198.51.100.7/32", "gateway": "192.0.2.66"}}}
	names := map[string]any{"part": "names", "hostname": "gw1", "dns_servers": []string{"192.0.2.66"}}
	if code, out := e.call(webUID, "PUT", "/api/v1/system", atok, routes); code != 200 || out["saved"] != true {
		t.Fatalf("without RADIUS: %d %v", code, out)
	}
	_, out := e.call(webUID, "GET", "/api/v1/config/candidate", stok, nil)
	with := strings.Replace(out["text"].(string)+radiusOn, "ten-chars!", "a-secret-of-16-at-least", 1)
	if code, out := e.call(webUID, "PUT", "/api/v1/config/candidate", stok, map[string]string{"text": with}); code != 200 || out["saved"] != true {
		t.Fatalf("enabling RADIUS: %d %v", code, out)
	}
	routes["gateways"] = []string{"192.0.2.9"}
	for what, body := range map[string]map[string]any{"routes": routes, "names": names,
		"addresses": {"part": "interface", "label": "Mgmt", "addresses": []string{"192.0.2.11/8"}, "allow": []string{"https", "ssh", "ping", "snmp"}}} {
		if code, out := e.call(webUID, "PUT", "/api/v1/system", atok, body); code != http.StatusForbidden || !strings.Contains(fmt.Sprint(out["message"]), "superuser") {
			t.Errorf("an admin changed the %s: %d %v", what, code, out)
		}
	}
	// The host name alone is the admin's still.
	if code, out := e.call(webUID, "PUT", "/api/v1/system", atok, map[string]any{"part": "names", "hostname": "gw9"}); code != 200 || out["saved"] != true {
		t.Errorf("the host name: %d %v", code, out)
	}
	_, out = e.call(webUID, "GET", "/api/v1/config/candidate", atok, nil)
	raw := strings.Replace(out["text"].(string), "gateway: 192.0.2.66", "gateway: 192.0.2.67", 1)
	if code, out := e.call(webUID, "PUT", "/api/v1/config/candidate", atok, map[string]string{"text": raw}); code != 200 || out["saved"] != false {
		t.Errorf("the raw editor: %d %v", code, out)
	}
	if code, out := e.call(webUID, "PUT", "/api/v1/system", stok, routes); code != 200 || out["saved"] != true {
		t.Errorf("a superuser: %d %v", code, out)
	}
}

// A new shared secret has 16 characters at least, on the page and in the
// raw editor; a shorter one that is stored is kept, and said.
func TestShortSharedSecrets(t *testing.T) {
	for _, kind := range []string{"radius", "tacacs"} {
		e := setup(t)
		configBackend(e)
		inner := e.s.Backend
		e.create("root2", accounts.RoleSuperuser)
		tok, _ := e.loginFully("root2")
		path := "/api/v1/authentication/" + kind
		set := func(secret string) (int, map[string]any) {
			body := map[string]any{"enabled": true, "servers": []string{"radius.lab.test"}, "secret": secret, "second_factor": true, "roles": []any{map[string]string{"value": "15", "role": "superuser"}}}
			if kind == "radius" {
				body["role_attribute"] = "filter-id"
			} else {
				body["role_attribute"], body["service"] = "priv-lvl", "shell"
			}
			return e.call(webUID, "PUT", path, tok, body)
		}
		if code, out := set("fifteen-charact"); code != 200 || out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), "at least 16") {
			t.Errorf("%s: a new short secret: %d %v", kind, code, out)
		}
		if code, out := set("sixteen-characte"); code != 200 || out["saved"] != true {
			t.Errorf("%s: 16 characters: %d %v", kind, code, out)
		}
		if _, out := e.call(webUID, "GET", path, tok, nil); out["short_secret"] != false {
			t.Errorf("%s: warned of 16 characters", kind)
		}
		// One stored by an earlier release.
		old := stored + strings.Replace(radiusOn, "radius:", kind+":", 1)
		inner(control.Request{Op: control.OpLoad, Text: old})
		_, out := e.call(webUID, "GET", path, tok, nil)
		if out["short_secret"] != true || strings.Contains(fmt.Sprint(out), "ten-chars!") {
			t.Errorf("%s: the short secret is not warned of, or shown: %v", kind, out)
		}
		if code, out := set("********"); code != 200 || out["saved"] != true {
			t.Errorf("%s: the stored secret kept: %d %v", kind, code, out)
		}
		// Typed, it is answered as any other that short: the answer does not
		// say that it is the one that is stored (F33, D363).
		_, right := set("ten-chars!")
		_, wrong := set("ten-chars?")
		if right["saved"] != false || fmt.Sprint(right) != fmt.Sprint(wrong) {
			t.Errorf("%s: the stored secret typed: %v, another: %v", kind, right, wrong)
		}
		_, out = e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
		text := out["text"].(string)
		if code, out := e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": text}); code != 200 || out["saved"] != true {
			t.Errorf("%s: the raw editor, unchanged: %d %v", kind, code, out)
		}
		i := strings.Index(text, "servers:")
		i += strings.Index(text[i:], "secret: ")
		j := i + strings.Index(text[i:], "\n")
		if code, out := e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": text[:i] + "secret: another-10" + text[j:]}); code != 200 || out["saved"] != false {
			t.Errorf("%s: the raw editor, a new short secret: %d %v", kind, code, out)
		}
	}
}

// vgwd is told who asks for a label: a management interface's is a
// superuser's while logins go to a RADIUS or TACACS+ server (D363).
func TestALabelIsAskedForWithTheRole(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		resp, err := inner(r)
		if r.Op == control.OpPorts {
			resp.Ports = []control.Port{{Device: "enX0", Label: "Mgmt"}, {Device: "enX1", Label: "Mgmt-02"}, {Device: "enX2"}}
		}
		return resp, err
	}
	e.call(webUID, "POST", "/api/v1/labels", tok, map[string]string{"label": "Mgmt-02", "device": "enX3"})
	// The Management page: one interface given up, another taken.
	e.call(webUID, "PUT", "/api/v1/system/interfaces", tok, map[string]any{"devices": []string{"enX0", "enX2"}})
	n := 0
	for _, r := range *asked {
		if r.Op == control.OpLabel {
			if n++; r.Role != accounts.RoleAdmin || r.By != "alice" {
				t.Errorf("%+v", r)
			}
		}
	}
	if n != 3 {
		t.Errorf("asked %d times", n)
	}
}
