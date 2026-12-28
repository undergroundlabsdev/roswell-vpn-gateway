// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const (
	saveNote = "Saved changes go into the candidate configuration. They take effect when you commit."
	nowNote  = "This occurs immediately. It is not part of a commit."
)

// Each form says when its change takes effect, with one of two fixed
// sentences under its buttons (D391): a change that waits for a commit and
// a change that occurs at once looked the same.
func TestFormsSayWhenAChangeTakesEffect(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	get := func(path string) string { return b.do("GET", path, nil, "").Body.String() }
	// A change to the candidate.
	for _, path := range []string{"/objects/ike-crypto/edit?name=p1-own", "/objects/addresses", "/objects/tags", "/management/names", "/management/address/edit?if=Mgmt",
		"/management/routes", "/management/syslog", "/management/web", "/management/alerts", "/management/admin-networks", "/management/time"} {
		if body := get(path); !strings.Contains(body, saveNote) {
			t.Errorf("%s does not say that its change waits for a commit", path)
		} else if strings.Contains(body, nowNote) {
			t.Errorf("%s says the two things", path)
		}
	}
	// An act that occurs at once.
	for _, path := range []string{"/objects/certificates", "/objects/cas", "/objects/trusted-cas", "/users", "/users/edit?name=bob", "/management/interface"} {
		if body := get(path); !strings.Contains(body, nowNote) {
			t.Errorf("%s does not say that its acts occur immediately", path)
		}
	}
	// The word Save is for a change to the candidate: the interfaces of the
	// management network change at once, so the button is Apply, and what
	// it does is said and not folded away.
	ifaces := get("/management/interface")
	if !strings.Contains(ifaces, `<button type="submit">Apply</button>`) || strings.Contains(ifaces, `<button type="submit">Save</button>`) || strings.Contains(ifaces, "What Save does") ||
		!strings.Contains(ifaces, "An interface that you select joins the management network immediately.") {
		t.Error("Management, Interfaces: the button is not Apply, or what it does is folded away")
	}
	// A VLAN without a label: Delete VLAN removes it at once, and says so.
	if vlan := get("/interfaces/edit?port=enX9"); strings.Contains(vlan, "Delete VLAN") && !strings.Contains(vlan, "Delete VLAN occurs immediately. It is not part of a commit.") {
		t.Error("Delete VLAN does not say that it occurs immediately")
	}
}

// An act that occurs at once and cannot be undone asks first, in one way
// (D391): the page shows what will occur, a box to select and the red
// button, and does nothing until the box is selected. Five such acts did
// the thing at the first click.
func TestActsThatCannotBeUndoneAskFirst(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	api.cluster = map[string]any{"mode": "clustered", "me": map[string]any{"name": "gw1"}, "peer": map[string]any{"name": "gw2"}}
	for _, c := range []struct {
		what, path string
		form       url.Values
		question   string
	}{
		{"delete an account", "/users/edit?name=bob", url.Values{"action": {"delete"}}, "Delete the account bob"},
		{"revoke a certificate", "/objects/cas", url.Values{"action": {"revoke"}, "ca": {"site-ca"}, "serial": {"1F"}}, "Revoke certificate 1F of site-ca"},
		{"delete a certificate", "/objects/certificates", url.Values{"action": {"delete"}, "name": {"gw3"}}, "Delete gw3"},
		{"leave the cluster", "/cluster", url.Values{"action": {"leave"}}, "Leave the cluster"},
		{"keep one member's data", "/cluster", url.Values{"action": {"keep-theirs"}}, "Keep the data of the other member"},
	} {
		c.form.Set("csrf", csrf)
		api.gone = ""
		w := b.do("POST", c.path, c.form, own)
		body := w.Body.String()
		if api.gone != "" || w.Code != http.StatusOK {
			t.Errorf("%s: done at the first click (%d, sent %q)", c.what, w.Code, api.gone)
		}
		for _, want := range []string{c.question, `<input type="checkbox" name="sure" value="1" data-seg-yes>`, `<input type="hidden" name="asked" value="1">`, nowNote} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: the question lacks %q", c.what, want)
			}
		}
		// The button without the box: the question again, with a word why.
		c.form.Set("asked", "1")
		if body = b.do("POST", c.path, c.form, own).Body.String(); api.gone != "" || !strings.Contains(body, "Select the box to confirm.") {
			t.Errorf("%s: without the box, sent %q", c.what, api.gone)
		}
		c.form.Set("sure", "1")
		if b.do("POST", c.path, c.form, own); api.gone == "" {
			t.Errorf("%s: with the box selected, nothing was sent", c.what)
		}
	}
}

// The field for the password of the admin who acts has one label on all
// pages: "Your password" (D391). It had five.
func TestYourPasswordHasOneLabel(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	for _, path := range []string{"/maintenance/updates", "/maintenance/power", "/system/backups", "/system/bundle", "/users", "/users/edit?name=bob", "/settings", "/changes/history"} {
		body := b.do("GET", path, nil, "").Body.String()
		for _, not := range []string{"Password of your account", "Your Password<", "Your own password", "Present password"} {
			if strings.Contains(body, not) {
				t.Errorf("%s still says %q", path, not)
			}
		}
	}
}

// A list offers "Add <thing>" in one way (D391): a quiet button below the
// list. A form that is in the page of the list opens from that button. The
// page of one object has the path line above its title, and its button is
// Add for a new object and Save for a change.
func TestListsAddInOneWay(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	get := func(path string) string { return b.do("GET", path, nil, "").Body.String() }
	for path, wants := range map[string][]string{
		"/vpn":                  {`<a class="button small quiet" href="/vpn/edit">Add VPN Connection</a>`},
		"/objects/ike-crypto":   {`<a class="button small quiet" href="/objects/ike-crypto/edit">Add IKE Crypto Profile</a>`},
		"/objects/ipsec-crypto": {`<a class="button small quiet" href="/objects/ipsec-crypto/edit">Add IPSec Crypto Profile</a>`},
		"/objects/addresses":    {`<summary class="addbutton">Add Address</summary>`},
		"/objects/tags":         {`<summary class="addbutton">Add Tag</summary>`},
		"/users":                {`<summary class="addbutton">Add User</summary>`},
		"/routing":              {`<summary class="addbutton">Add Virtual Router</summary>`},
		"/interfaces/tunnel":    {`<a class="button small quiet" href="/interfaces/tunnel/add">Add Tunnel Interface</a>`},
	} {
		body := get(path)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
		for _, not := range []string{"New VPN Connection", ">New profile<", "Add an address", "Add a tag", "Add a user", "Add a Virtual Router"} {
			if strings.Contains(body, not) {
				t.Errorf("%s still says %q", path, not)
			}
		}
	}
	// The page of one object: the path line, and Add or Save.
	for path, wants := range map[string][]string{
		"/vpn/edit":                            {`<p class="crumb"><a href="/vpn">VPN Connections</a> ›</p>`, `name="action" value="save">Add</button>`},
		"/objects/ike-crypto/edit":             {`<p class="crumb"><a href="/objects/ike-crypto">IKE Crypto Profiles</a> ›</p>`, "<h1>Add IKE Crypto Profile</h1>", `name="action" value="save">Add</button>`},
		"/objects/ike-crypto/edit?name=p1-own": {`<p class="crumb"><a href="/objects/ike-crypto">IKE Crypto Profiles</a> ›</p>`, `name="action" value="save">Save</button>`},
		"/interfaces/tunnel/edit?id=2":         {`<p class="crumb"><a href="/interfaces/tunnel">Tunnel Interfaces</a> ›</p>`},
		"/interfaces/tunnel/add":               {`<p class="crumb"><a href="/interfaces/tunnel">Tunnel Interfaces</a> ›</p>`},
		"/interfaces/edit?port=enX1":           {`<p class="crumb"><a href="/interfaces">Ethernet Interfaces</a> ›</p>`},
	} {
		body := get(path)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
	}
}

// The same kind of value is asked in the same way (D391, the part that
// needs no decision): a secret that is stored shows "unchanged. Type a new
// one to replace it." in its empty field; "no CA selected" for a server
// that the gateway calls has one text; a time has its notation in a hint.
func TestTheSameKindOfValueIsAskedInOneWay(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	get := func(path string) string { return b.do("GET", path, nil, "").Body.String() }
	const noCA = "The CAs of the operating system"
	for path, wants := range map[string][]string{
		"/management/alerts":                   {`<option value="">` + noCA + `</option>`},
		"/authentication/ldap":                 {noCA},
		"/objects/ike-crypto/edit?name=p1-own": {"Type the time in this format: 30s, 5m or 1h."},
	} {
		body := get(path)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
		for _, not := range []string{"The public CAs", "Operating system's certificate authorities"} {
			if strings.Contains(body, not) {
				t.Errorf("%s still says %q", path, not)
			}
		}
	}
}
