// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
)

// The web interface's certificates through the API (D346): saved in this
// gateway's section of the candidate by an admin; the lists offer this
// gateway's certificates with their keys, each said to be ML-DSA or not,
// with the warning vgwd gives.
func TestWebCertificatesAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpShow {
			// vgwd says whose view it is: the choice is in that
			// gateway's section.
			resp, err := inner(r)
			resp.Gateway, resp.GatewayName = "cf61d42d-5d44-4c47-9bd8-63845817669d", "gw1"
			return resp, err
		}
		if r.Op == control.OpPKI && r.Sub == control.PKIList {
			return &control.Response{OK: true, PKI: []control.PKIItem{
				{Kind: control.PKIKindCert, Name: "web-ec", KeyType: "ECDSA P-256", WebWarning: "the CA CN=x above it has an ECDSA P-256 key"},
				{Kind: control.PKIKindCert, Name: "web-pq", KeyType: "ML-DSA-87"},
				{Kind: control.PKIKindPeer, Name: "peer", KeyType: "ECDSA P-256"},
				{Kind: control.PKIKindCA, Name: "ca", KeyType: "ML-DSA-87"}}}, nil
		}
		return inner(r)
	}
	e.create("alice", accounts.RoleAdmin)
	e.create("ro", accounts.RoleReadOnly)
	tok, _ := e.loginFully("alice")
	in := map[string]any{"classical": "web-ec", "mldsa": " web-pq "}
	if code, out := e.call(webUID, "PUT", "/api/v1/web-certificates", tok, in); code != 200 || out["saved"] != true {
		t.Fatalf("save: %d %v", code, out)
	}
	var load control.Request
	for _, r := range *asked {
		if r.Op == control.OpLoad {
			load = r
		}
	}
	if !strings.Contains(load.Text, "web_certificates:") || !strings.Contains(load.Text, "classical: web-ec") || !strings.Contains(load.Text, "mldsa: web-pq\n") {
		t.Errorf("vgwd was given:\n%s", load.Text)
	}
	code, out := e.call(webUID, "GET", "/api/v1/web-certificates", tok, nil)
	certs, _ := out["certificates"].([]any)
	if code != 200 || out["classical"] != "web-ec" || out["mldsa"] != "web-pq" || len(certs) != 2 {
		t.Fatalf("read: %d %v", code, out)
	}
	if c := certs[0].(map[string]any); c["name"] != "web-ec" || c["mldsa"] != false || !strings.Contains(c["warning"].(string), "P-256") {
		t.Errorf("%v", c)
	}
	if c := certs[1].(map[string]any); c["name"] != "web-pq" || c["mldsa"] != true {
		t.Errorf("%v", c)
	}
	// Both back to none: nothing is left in the file.
	if code, _ := e.call(webUID, "PUT", "/api/v1/web-certificates", tok, map[string]any{"classical": "", "mldsa": ""}); code != 200 {
		t.Fatal(code)
	}
	if last := (*asked)[len(*asked)-1]; last.Op != control.OpLoad || strings.Contains(last.Text, "web_certificates") {
		t.Errorf("vgwd was given:\n%s", last.Text)
	}
	rtok, _ := e.loginFully("ro")
	if code, _ := e.call(webUID, "PUT", "/api/v1/web-certificates", rtok, in); code != http.StatusForbidden {
		t.Errorf("read-only saved: %d", code)
	}
	if code, _ := e.call(webUID, "GET", "/api/v1/web-certificates", rtok, nil); code != 200 {
		t.Errorf("read: %d", code)
	}
}
