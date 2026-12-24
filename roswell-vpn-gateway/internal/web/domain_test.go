// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Management, Host Name and DNS (D376): the field Domain name under the
// host name, with the full name that the two make. An empty field removes
// a domain that the page showed; a field that was empty and stays empty
// sends nothing, so that the domain stays as it is.
func TestDomainNameField(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()

	// Nothing set: the field shows the domain that the system has now.
	api.nowDomain = "lab.example"
	body := b.do("GET", "/management/names", nil, "").Body.String()
	for _, want := range []string{`<label for="domain">Domain name</label>`,
		`<input id="domain" name="domain" type="text" value="lab.example"`,
		`<input type="hidden" name="domain_shown" value="lab.example">`,
		"The full name of the gateway is <strong>gw1.lab.example</strong>.",
		"the gateway makes its own web certificate again with the new name"} {
		if !strings.Contains(body, want) {
			t.Errorf("the names page lacks %q", want)
		}
	}
	if strings.Index(body, `for="hostname"`) > strings.Index(body, `for="domain"`) {
		t.Error("the domain is not under the host name")
	}

	for _, c := range []struct {
		form url.Values
		want string
	}{
		// A domain typed: sent.
		{url.Values{"hostname": {"gw1"}, "domain": {" example.net "}, "domain_shown": {"lab.example"}}, `{"dns_search":[],"dns_servers":[],"domain":"example.net","hostname":"gw1","part":"names"}`},
		// The field emptied: no domain.
		{url.Values{"hostname": {"gw1"}, "domain": {""}, "domain_shown": {"lab.example"}}, `{"dns_search":[],"dns_servers":[],"hostname":"gw1","no_domain":true,"part":"names"}`},
		// Empty, and empty before: nothing about the domain.
		{url.Values{"hostname": {"gw1"}, "domain": {""}, "domain_shown": {""}}, `{"dns_search":[],"dns_servers":[],"hostname":"gw1","part":"names"}`},
	} {
		c.form.Set("csrf", csrf)
		w := b.do("POST", "/management/names", c.form, own)
		if w.Code != http.StatusOK || strings.TrimSpace(api.gone) != "PUT /api/v1/system "+c.want {
			t.Errorf("%v: %d sent:\n%s", c.form, w.Code, api.gone)
		}
	}

	// Set: the value set, not the system's.
	api.domain = "example.org"
	body = b.do("GET", "/management/names", nil, "").Body.String()
	if !strings.Contains(body, `<input id="domain" name="domain" type="text" value="example.org"`) || !strings.Contains(body, "<strong>gw1.example.org</strong>") {
		t.Error("the domain set is not shown")
	}
	// No domain set: the field is empty, and so is what it showed.
	api.domain, api.noDomain = "", true
	body = b.do("GET", "/management/names", nil, "").Body.String()
	if !strings.Contains(body, `<input id="domain" name="domain" type="text" value=""`) || !strings.Contains(body, `<input type="hidden" name="domain_shown" value="">`) ||
		!strings.Contains(body, "The full name of the gateway is <strong>gw1</strong>.") {
		t.Error("no domain is not shown")
	}
}

// A web certificate of the PKI that does not contain the full name gets a
// note on the names page and on the Web Certificate tab (D376). The
// gateway does not change that certificate: the admin gets a new one.
func TestANoteWhenTheWebCertificateLacksTheFullName(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	const note = "The web certificate web-p256 does not contain the full name gw1.lab.example."
	api.nowDomain = "lab.example"
	for _, path := range []string{"/management/names", "/management/web"} {
		if body := b.do("GET", path, nil, "").Body.String(); !strings.Contains(body, note) {
			t.Errorf("%s: no note", path)
		}
	}
	for _, names := range [][]string{{"172.30.10.111", "GW1.lab.example"}, {"*.lab.example"}} {
		api.webNames = names
		if body := b.do("GET", "/management/names", nil, "").Body.String(); strings.Contains(body, "does not contain the full name") {
			t.Errorf("%v: a note", names)
		}
	}
	// A wildcard covers one part of a name only.
	api.webNames, api.nowDomain = []string{"*.example"}, "lab.example"
	if body := b.do("GET", "/management/names", nil, "").Body.String(); !strings.Contains(body, note) {
		t.Error("*.example covers gw1.lab.example")
	}
	// No domain: no full name, no note.
	api.webNames, api.nowDomain = nil, ""
	if body := b.do("GET", "/management/names", nil, "").Body.String(); strings.Contains(body, "does not contain the full name") {
		t.Error("a note without a domain")
	}
}
