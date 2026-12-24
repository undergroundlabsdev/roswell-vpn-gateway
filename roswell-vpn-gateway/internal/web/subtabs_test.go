// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The sub-tabs of the settings pages (D381), as those of the
// Authentication pages (D380), and the tabs of the crypto profile form.

// tabOfPage is one sub-tab: its part, its address and its name.
type tabOfPage struct{ sub, href, name string }

// checkSubTabs checks the sub-tabs of a page: the first is the default,
// each is in its place with its address, the open one is marked, there is
// no other one, and the open part is shown and the others are in the page
// but hidden.
func checkSubTabs(t *testing.T, what, page, label string, tabs []tabOfPage, open string) {
	t.Helper()
	nav := `<nav class="tabs subtabs" aria-label="` + label + `" data-default="` + tabs[0].sub + `" data-subtabs>`
	at := strings.Index(page, nav)
	if at < 0 {
		t.Errorf("%s: no sub-tabs %q, or %s is not the default", what, label, tabs[0].sub)
		return
	}
	end := at + strings.Index(page[at:], "</nav>")
	if n := strings.Count(page[at:end], "data-sub="); n != len(tabs) {
		t.Errorf("%s: %d sub-tabs, want %d", what, n, len(tabs))
	}
	for _, tab := range tabs {
		mark := ""
		if tab.sub == open {
			mark = ` aria-current="page"`
		}
		link := `<a href="` + tab.href + `" data-sub="` + tab.sub + `"` + mark + `>` + tab.name
		i := strings.Index(page[at:end], link)
		if i < 0 {
			t.Errorf("%s: no sub-tab %s, or not in its place", what, link)
			continue
		}
		at += i
		shown, hidden := strings.Contains(page, `data-subpanel="`+tab.sub+`">`), strings.Contains(page, `data-subpanel="`+tab.sub+`" hidden>`)
		if shown == hidden || shown != (tab.sub == open) {
			t.Errorf("%s: the part %s: shown %v, hidden %v; open is %s", what, tab.sub, shown, hidden, open)
		}
	}
}

// partOf is the element of the page that has the attribute attr="name",
// to its end tag: a part of a page.
func partOf(page, attr, name string) string {
	i := strings.Index(page, attr+`="`+name+`"`)
	if i < 0 {
		return ""
	}
	start := strings.LastIndex(page[:i], "<")
	tag := page[start+1:]
	tag = tag[:strings.IndexAny(tag, " >")]
	depth, j := 0, start
	for {
		o, c := strings.Index(page[j:], "<"+tag), strings.Index(page[j:], "</"+tag+">")
		if c < 0 {
			return page[start:]
		}
		if o >= 0 && o < c && (page[j+o+len(tag)+1] == ' ' || page[j+o+len(tag)+1] == '>') {
			depth++
			j += o + 1
			continue
		}
		if o >= 0 && o < c {
			j += o + 1
			continue
		}
		depth--
		j += c + len(tag) + 3
		if depth == 0 {
			return page[start:j]
		}
	}
}

// inPart checks that each text is in the part, and that it is not in the
// page outside the part.
func inPart(t *testing.T, what, page, attr, name string, texts ...string) {
	t.Helper()
	part := partOf(page, attr, name)
	for _, text := range texts {
		if !strings.Contains(part, text) {
			t.Errorf("%s: %q is not in the part %s", what, text, name)
		} else if strings.Count(page, text) != strings.Count(part, text) {
			t.Errorf("%s: %q is also outside the part %s", what, text, name)
		}
	}
}

// formFrom is the page from start to the end of its form.
func formFrom(t *testing.T, page, start string) string {
	t.Helper()
	i := strings.Index(page, start)
	if i < 0 {
		t.Errorf("no %s", start)
		return ""
	}
	form := page[i:]
	return form[:strings.Index(form, "</form>")+1]
}

func TestPartOf(t *testing.T) {
	page := `<p>a</p><div data-subpanel="x"><div>b</div><details>c</details></div><div data-subpanel="y" hidden>d</div>`
	if got := partOf(page, "data-subpanel", "x"); got != `<div data-subpanel="x"><div>b</div><details>c</details></div>` {
		t.Errorf("%q", got)
	}
	if got := partOf(page, "data-subpanel", "y"); got != `<div data-subpanel="y" hidden>d</div>` {
		t.Errorf("%q", got)
	}
}

// The Accounts page had sub-tabs too (D381): System › Users and the page
// of each user replace it (D382), with their tests in users_test.go.

// Management › Alerts (D381): Email, Webhook, Events and Sent Alerts. The
// settings are one form: Save sends every part. The test alert and the
// list are on Sent Alerts, without Save.
func TestAlertsSubTabs(t *testing.T) {
	b, api := newAlertsBrowser(t)
	csrf := b.in()
	api.settings = map[string]any{"enabled": true, "email": map[string]any{"server": "mail.lab.test", "to": []string{"noc@lab.test"}}}
	tabs := []tabOfPage{{"email", "/management/alerts", "Email"}, {"webhook", "/management/alerts?sub=webhook", "Webhook"},
		{"events", "/management/alerts?sub=events", "Events"}, {"sent", "/management/alerts?sub=sent", "Sent Alerts"}}
	page := b.do("GET", "/management/alerts", nil, "").Body.String()
	checkSubTabs(t, "alerts", page, "Parts of Alerts", tabs, "email")
	inPart(t, "alerts", page, "data-subpanel", "email", `name="email_server"`, `name="email_password"`, "<h2>Email Recipients</h2>", `id="recipient1"`)
	inPart(t, "alerts", page, "data-subpanel", "webhook", `name="webhook_url"`, `name="webhook_secret"`)
	inPart(t, "alerts", page, "data-subpanel", "events", `name="event" value="vpn"`, `name="all_updates"`, "Monitored VPN Connections: site-b.",
		"To monitor a VPN Connection, select Monitored on its Alerting tab.")
	inPart(t, "alerts", page, "data-subpanel", "sent", `value="test"`, "Send a Test Alert", "<h2>Sent Alerts</h2>", "VPN Connection site-b is down on gw1.")
	// One settings form with every part of the settings, the state and Save.
	if !strings.Contains(page, `<form method="post" action="/management/alerts" autocomplete="off" data-subform data-subhide="sent">`) {
		t.Fatal("the settings form does not come back to Email, or is not hidden on Sent Alerts")
	}
	form := formFrom(t, page, `data-subform`)
	for _, want := range []string{`name="enabled"`, `data-subpanel="email"`, `data-subpanel="webhook"`, `data-subpanel="events"`, `<button type="submit" name="action" value="save">Save</button>`} {
		if !strings.Contains(form, want) {
			t.Errorf("the settings form lacks %q", want)
		}
	}
	if strings.Contains(form, `value="test"`) || strings.Contains(form, `data-subpanel="sent"`) {
		t.Error("the test or the list is in the settings form")
	}
	for sub, open := range map[string]string{"webhook": "webhook", "events": "events", "sent": "sent", "nonsense": "email"} {
		page := b.do("GET", "/management/alerts?sub="+sub, nil, "").Body.String()
		checkSubTabs(t, "alerts?sub="+sub, page, "Parts of Alerts", tabs, open)
		action := `action="/management/alerts?sub=` + open + `"`
		if open == "email" {
			action = `action="/management/alerts"`
		}
		hide := map[bool]string{true: " hidden", false: ""}[open == "sent"]
		if !strings.Contains(page, `<form method="post" `+action+` autocomplete="off" data-subform data-subhide="sent"`+hide+`>`) {
			t.Errorf("alerts?sub=%s: the settings form does not come back to its part", sub)
		}
	}
	// Save comes back to its part; the test to Sent Alerts.
	w := b.do("POST", "/management/alerts?sub=events", url.Values{"csrf": {csrf}, "action": {"save"}, "enabled": {"1"}}, own)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/management/alerts?done=saved&sub=events" {
		t.Errorf("save: %d %q", w.Code, w.Header().Get("Location"))
	}
	body := b.do("POST", "/management/alerts", url.Values{"csrf": {csrf}, "action": {"test"}}, own).Body.String()
	checkSubTabs(t, "a test", body, "Parts of Alerts", tabs, "sent")
	if !strings.Contains(partOf(body, "data-subpanel", "sent"), "<h2>Test Alert</h2>") {
		t.Error("the result of the test is not on Sent Alerts")
	}
	if !strings.Contains(page, `<form method="post" action="/management/alerts?sub=sent" autocomplete="off">`) {
		t.Error("the test form does not come back to Sent Alerts")
	}
	// Read-only: the parts, no Save and no test.
	api.role = "readonly"
	page = b.do("GET", "/management/alerts", nil, "").Body.String()
	checkSubTabs(t, "alerts, read-only", page, "Parts of Alerts", tabs, "email")
	if strings.Contains(page, `value="save"`) || strings.Contains(page, `value="test"`) {
		t.Error("a read-only account gets the buttons")
	}
}

// Maintenance › Updates (D381): Status and Schedule.
func TestUpdatesSubTabs(t *testing.T) {
	b, _, m, csrf := newMaint(t)
	tabs := []tabOfPage{{"status", "/maintenance/updates", "Status"}, {"schedule", "/maintenance/updates?sub=schedule", "Schedule"}}
	page := b.do("GET", "/maintenance/updates", nil, "").Body.String()
	checkSubTabs(t, "updates", page, "Parts of Updates", tabs, "status")
	inPart(t, "updates", page, "data-subpanel", "status", "<h2>Waiting Updates</h2>", `value="check"`, `value="install"`, "<h2>Last Update</h2>")
	inPart(t, "updates", page, "data-subpanel", "schedule", "<h2>Schedule</h2>", `name="enabled"`, `name="time"`, `value="save"`)
	for sub, open := range map[string]string{"schedule": "schedule", "status": "status", "nonsense": "status"} {
		checkSubTabs(t, "updates?sub="+sub, b.do("GET", "/maintenance/updates?sub="+sub, nil, "").Body.String(), "Parts of Updates", tabs, open)
	}
	if !strings.Contains(page, `<form method="post" action="/maintenance/updates?sub=schedule" autocomplete="off" data-subpanel="schedule" hidden>`) {
		t.Error("the schedule form does not come back to Schedule")
	}
	w := b.do("POST", "/maintenance/updates?sub=schedule", url.Values{"csrf": {csrf}, "do": {"save"}, "schedule": {"daily"}, "time": {"03:00"}}, own)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/maintenance/updates?done=saved&sub=schedule" {
		t.Errorf("save: %d %q", w.Code, w.Header().Get("Location"))
	}
	// A form shown again comes back to its part.
	body := b.do("POST", "/maintenance/updates?sub=schedule", url.Values{"csrf": {csrf}, "do": {"nothing"}}, own).Body.String()
	checkSubTabs(t, "shown again", body, "Parts of Updates", tabs, "schedule")
	_ = m
	body = b.do("POST", "/maintenance/updates", url.Values{"csrf": {csrf}, "do": {"check"}}, own).Body.String()
	checkSubTabs(t, "Check Now", body, "Parts of Updates", tabs, "status")
}

// Management › IP Address, one management interface (D381): IP Addresses
// and Services, in one form.
func TestManagementInterfaceSubTabs(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	tabs := []tabOfPage{{"ip", "/management/address/edit?if=Mgmt-02", "IP Addresses"}, {"services", "/management/address/edit?if=Mgmt-02&amp;sub=services", "Services"}}
	page := b.do("GET", "/management/address/edit?if=Mgmt-02", nil, "").Body.String()
	checkSubTabs(t, "interface", page, "Parts of the interface", tabs, "ip")
	if i, j := strings.Index(page, "<h2>Interface <code>enX8</code></h2>"), strings.Index(page, "data-subtabs"); i < 0 || i > j {
		t.Error("the interface is not named above the sub-tabs")
	}
	inPart(t, "interface", page, "data-subpanel", "ip", `data-name="addresses"`, "IP Addresses</legend>")
	inPart(t, "interface", page, "data-subpanel", "services", `name="service" value="https"`, `name="service" value="snmp"`, "Management services</legend>")
	form := formFrom(t, page, `<form method="post" action="/management/address/edit" autocomplete="off" data-subform>`)
	if !strings.Contains(form, `data-subpanel="ip"`) || !strings.Contains(form, `data-subpanel="services"`) || !strings.Contains(form, `<button type="submit">Save</button>`) {
		t.Error("the parts and Save are not in one form")
	}
	for sub, open := range map[string]string{"services": "services", "ip": "ip", "nonsense": "ip"} {
		page := b.do("GET", "/management/address/edit?if=Mgmt-02&sub="+sub, nil, "").Body.String()
		checkSubTabs(t, "interface?sub="+sub, page, "Parts of the interface", tabs, open)
		if open == "services" && !strings.Contains(page, `action="/management/address/edit?sub=services" autocomplete="off" data-subform>`) {
			t.Error("the form does not come back to Services")
		}
	}
	// A save with problems comes back to its part.
	api.problems = []string{"management: no interface keeps HTTPS or SSH"}
	body := b.do("POST", "/management/address/edit?sub=services", url.Values{"csrf": {csrf}, "if": {"Mgmt-02"}, "addresses": {"10.31.5.12/24"}}, own).Body.String()
	checkSubTabs(t, "a save with problems", body, "Parts of the interface", tabs, "services")
}

// Backups (D381): Status, Server, Schedule and Encryption for a superuser,
// in one form; Confirm and the buttons under every part.
func TestBackupsSubTabs(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	csrf := b.in()
	tabs := []tabOfPage{{"status", "/system/backups", "Status"}, {"server", "/system/backups?sub=server", "Server"},
		{"schedule", "/system/backups?sub=schedule", "Schedule"}, {"encryption", "/system/backups?sub=encryption", "Encryption"}}
	page := b.do("GET", "/system/backups", nil, "").Body.String()
	checkSubTabs(t, "backups", page, "Parts of Backups", tabs, "status")
	inPart(t, "backups", page, "data-subpanel", "status", `name="enabled"`, "<h2>Last backup</h2>", "Permission denied (publickey).")
	inPart(t, "backups", page, "data-subpanel", "server", `name="server"`, `name="port"`, `name="user"`, `name="directory"`, `value="scan"`, "ssh-ed25519 AAAAgw roswell@gw1", "ssh-ed25519 AAAAgw2 roswell@gw2", "authorized_keys")
	inPart(t, "backups", page, "data-subpanel", "schedule", `name="schedule"`, `name="weekday"`, `name="time"`)
	inPart(t, "backups", page, "data-subpanel", "encryption", `name="passphrase"`)
	form := formFrom(t, page, `<form method="post" action="/system/backups" autocomplete="off" data-subform>`)
	for _, sub := range []string{"status", "server", "schedule", "encryption"} {
		if !strings.Contains(form, `data-subpanel="`+sub+`"`) {
			t.Errorf("the part %s is not in the one form", sub)
		}
	}
	// Confirm and the buttons are in no part: under every part.
	for _, want := range []string{"<h2>Confirm</h2>", `name="password"`, `value="save"`, `value="test"`, `value="run"`} {
		if !strings.Contains(form, want) {
			t.Errorf("the form lacks %q", want)
		}
		for _, sub := range []string{"status", "server", "schedule", "encryption"} {
			if strings.Contains(partOf(page, "data-subpanel", sub), want) {
				t.Errorf("%q is only on %s", want, sub)
			}
		}
	}
	for sub, open := range map[string]string{"server": "server", "schedule": "schedule", "encryption": "encryption", "nonsense": "status"} {
		page := b.do("GET", "/system/backups?sub="+sub, nil, "").Body.String()
		checkSubTabs(t, "backups?sub="+sub, page, "Parts of Backups", tabs, open)
		if open != "status" && !strings.Contains(page, `<form method="post" action="/system/backups?sub=`+open+`" autocomplete="off" data-subform>`) {
			t.Errorf("backups?sub=%s: the form does not come back to its part", sub)
		}
	}
	values := url.Values{"csrf": {csrf}, "server": {"backup.lab.test"}, "user": {"roswell"}, "schedule": {"daily"}, "time": {"02:30"}, "password": {"pw"}}
	values.Set("do", "scan")
	body := b.do("POST", "/system/backups?sub=server", values, own).Body.String()
	checkSubTabs(t, "the server's key read", body, "Parts of Backups", tabs, "server")
	if !strings.Contains(partOf(body, "data-subpanel", "server"), "SHA256:abcdef") {
		t.Error("the keys read are not on Server")
	}
	values.Set("pin", "ssh-ed25519 AAAAhost")
	if w := b.do("POST", "/system/backups?sub=server", values, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/system/backups?done=saved&sub=server" {
		t.Errorf("pin: %d %q", w.Code, w.Header().Get("Location"))
	}
	// Anyone else: what is set, without sub-tabs.
	f.role = "admin"
	page = b.do("GET", "/system/backups?sub=server", nil, "").Body.String()
	if strings.Contains(page, "data-subtabs") || strings.Contains(page, "data-subpanel") || !strings.Contains(page, "<h2>Last backup</h2>") ||
		!strings.Contains(page, "ssh-ed25519 AAAAgw roswell@gw1") || !strings.Contains(page, "Only a superuser") {
		t.Error("an admin gets sub-tabs, or not what is set")
	}
}

// The crypto profile form (D381): the name above, then the tabs
// Algorithms, Post-Quantum and Advanced, as the tabs of the VPN Connection
// form: every part in the one form, and without the script a tab is a
// button that sends the form and gets it back with that tab open.
func TestCryptoProfileTabs(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	button := func(tab, name string, open bool) string {
		mark := ""
		if open {
			mark = ` aria-current="page"`
		}
		return `<button type="submit" name="action" value="tab-` + tab + `" data-tab="` + tab + `" formnovalidate` + mark + `>` + name
	}
	check := func(what, page, open string) {
		t.Helper()
		at := strings.Index(page, `<div class="tabs" role="group" aria-label="Parts of the profile">`)
		if at < 0 || strings.Index(page, `name="name"`) > at {
			t.Errorf("%s: no tabs, or the name is not above them", what)
			return
		}
		for _, tab := range [][2]string{{"algorithms", "Algorithms"}, {"pq", "Post-Quantum"}, {"advanced", "Advanced"}} {
			i := strings.Index(page[at:], button(tab[0], tab[1], tab[0] == open))
			if i < 0 {
				t.Errorf("%s: no tab %s, or not in its place", what, tab[0])
				continue
			}
			at += i
			shown, hidden := strings.Contains(page, `<div class="panel" data-panel="`+tab[0]+`">`), strings.Contains(page, `<div class="panel" data-panel="`+tab[0]+`" hidden>`)
			if shown == hidden || shown != (tab[0] == open) {
				t.Errorf("%s: the part %s: shown %v, hidden %v", what, tab[0], shown, hidden)
			}
		}
		if !strings.Contains(page, `<input type="hidden" name="tab" value="`+open+`">`) {
			t.Errorf("%s: the form does not keep its tab", what)
		}
	}
	page := b.do("GET", "/objects/ike-crypto/edit?name=p1-own", nil, "").Body.String()
	check("IKE", page, "algorithms")
	inPart(t, "IKE", page, "data-panel", "algorithms", "Encryption</legend>", "Authentication</legend>", "DH group</legend>", `name="dh" value="ecp256" checked`)
	inPart(t, "IKE", page, "data-panel", "pq", "Post-quantum key exchange</legend>", `name="additional_ke"`, `name="pq_required"`)
	inPart(t, "IKE", page, "data-panel", "advanced", "Dead peer detection</legend>", `name="dpd_interval"`, `name="fragmentation"`, `name="force_encap"`, `name="comment"`)
	if strings.Contains(page, "<summary>Advanced</summary>") || strings.Contains(page, "Post-Quantum <span") {
		t.Error("the tabs are still in a folded part, or a post-quantum key exchange is marked where none is chosen")
	}
	if i, j := strings.Index(page, `data-panel="advanced"`), strings.Index(page, `<div class="actions"><button type="submit" name="action" value="save">Save</button>`); i < 0 || j < i || !strings.Contains(page, `value="delete"`) {
		t.Error("Save is not under the parts")
	}
	for tab, open := range map[string]string{"pq": "pq", "advanced": "advanced", "nonsense": "algorithms"} {
		check("IKE?tab="+tab, b.do("GET", "/objects/ike-crypto/edit?name=p1-own&tab="+tab, nil, "").Body.String(), open)
	}
	// An IPSec profile: the group for new keys is an algorithm; the
	// post-quantum key exchange chosen is marked on its tab.
	page = b.do("GET", "/objects/ipsec-crypto/edit?name=p2-own", nil, "").Body.String()
	check("IPSec", page, "algorithms")
	inPart(t, "IPSec", page, "data-panel", "algorithms", "Encryption</legend>", "Authentication</legend>", `name="pfs_dh"`)
	inPart(t, "IPSec", page, "data-panel", "pq", `name="additional_ke" value="mlkem768" checked`, `name="pq_required" value="1" checked`)
	inPart(t, "IPSec", page, "data-panel", "advanced", `name="anti_replay"`, `name="replay_window"`, `name="copy_df"`, `name="copy_tos"`, `name="comment"`)
	if !strings.Contains(page, button("pq", "Post-Quantum", false)+` <span class="count">on</span></button>`) {
		t.Error("the chosen post-quantum key exchange is not marked on its tab")
	}
	// Without the script: a tab sends the form, which comes back as typed
	// with that tab open, and nothing is saved.
	api.gone = ""
	w := b.do("POST", "/objects/ike-crypto/edit", url.Values{"csrf": {csrf}, "action": {"tab-advanced"}, "tab": {"algorithms"}, "name": {"p1-own"}, "version": {"2"},
		"lifetime": {"7h"}, "encryption": {"aes128"}, "dpd_interval": {"42s"}}, own)
	if body := w.Body.String(); w.Code != http.StatusOK || api.gone != "" || !strings.Contains(body, `value="7h"`) || !strings.Contains(body, `value="42s"`) ||
		!strings.Contains(body, `name="encryption" value="aes128" checked`) {
		t.Errorf("a tab: %d %q", w.Code, api.gone)
	} else {
		check("a tab", body, "advanced")
	}
	// A save that is refused comes back to the tab that was open.
	body := b.do("POST", "/objects/ipsec-crypto/edit", url.Values{"csrf": {csrf}, "action": {"save"}, "tab": {"pq"}, "new": {"1"}, "name": {"p2-builtin"}}, own).Body.String()
	if !strings.Contains(body, "exists already") {
		t.Error("the taken name is not refused")
	}
	check("a save refused", body, "pq")
	// A built-in profile is still not opened for editing.
	if w := b.do("GET", "/objects/ike-crypto/edit?name=p1-builtin&tab=pq", nil, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a built-in profile opened for editing: %d", w.Code)
	}
}

// After Save, the Authentication pages come back to the part that was
// open (D380, D381), and the script knows the default part of each page
// and opens the part of a field that the browser refuses.
func TestSubTabsComeBack(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	csrf := b.in()
	form := url.Values{"csrf": {csrf}, "action": {"save"}, "enabled": {"1"}, "servers": {"172.30.10.113"}, "service": {"shell"}, "role_attribute": {"priv-lvl"}}
	if w := b.do("POST", "/authentication/tacacs?sub=roles", form, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/authentication/tacacs?done=saved&sub=roles" {
		t.Errorf("TACACS+ save: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w := b.do("POST", "/authentication/tacacs", form, own); w.Header().Get("Location") != "/authentication/tacacs?done=saved" {
		t.Errorf("TACACS+ save on Server: %q", w.Header().Get("Location"))
	}
	for _, path := range []string{"/authentication/ldap", "/authentication/radius", "/authentication/tacacs"} {
		if page := b.do("GET", path, nil, "").Body.String(); !strings.Contains(page, `data-default="server" data-subtabs>`) {
			t.Errorf("%s: Server is not the default", path)
		}
	}
	js := b.do("GET", "/static/form.js", nil, "").Body.String()
	// form.action is the button named "action" of these forms, not the
	// form's target: the script uses the attribute.
	for _, want := range []string{`getAttribute("data-default")`, `addEventListener("invalid"`, "[data-subpanel]", "[data-panel]", `form.getAttribute("action")`, `form.setAttribute("action"`} {
		if !strings.Contains(js, want) {
			t.Errorf("form.js lacks %q", want)
		}
	}
	// The first Save of a form, hidden, is the button that Enter presses:
	// a style for all buttons showed it (D361 to D380).
	if css := b.do("GET", "/static/style.css", nil, "").Body.String(); !strings.Contains(css, "button[hidden], [data-subpanel][hidden], [data-subhide][hidden] { display: none; }") {
		t.Error("a hidden button or part is shown")
	}
	if strings.Contains(js, `want === "server"`) {
		t.Error("form.js still knows the parts of the Authentication pages by name")
	}
}
