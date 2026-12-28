// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// maintAPI answers the maintenance part of the API as vgw-api would, and
// keeps what was sent.
type maintAPI struct {
	state    map[string]any
	schedule map[string]any
	sent     []string
	members  []map[string]any
	editing  string
	refuse   string
}

func (m *maintAPI) answer(method, path string, body any) (int, any, bool) {
	b, _ := json.Marshal(body)
	switch {
	case path == "/api/v1/overview":
		return 200, map[string]any{"Hostname": "gw1", "members": m.members, "editing": m.editing,
			"updates": map[string]any{"total": 3, "security": 1, "packages": []string{"libc6", "tzdata", "frr"}, "reboot": true}}, true
	case method == "GET" && path == "/api/v1/updates":
		return 200, map[string]any{"schedule": m.schedule, "pending": false, "running": m.schedule["enabled"], "weekdays": []string{"sunday", "monday"}, "state": m.state}, true
	case method == "PUT" && path == "/api/v1/updates", method == "POST" && (strings.HasPrefix(path, "/api/v1/updates/") || path == "/api/v1/system/power"):
		m.sent = append(m.sent, method+" "+path+" "+string(b))
		if m.refuse != "" {
			return 200, map[string]any{"ok": false, "message": m.refuse}, true
		}
		if method == "PUT" {
			return 200, map[string]any{"saved": true, "problems": []string{}}, true
		}
		return 200, map[string]any{"ok": true, "message": "The gateway restarts in a few seconds."}, true
	}
	return 0, nil, false
}

func newMaint(t *testing.T) (*browser, *fakeAPI, *maintAPI, string) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	m := &maintAPI{schedule: map[string]any{"enabled": false, "schedule": "daily", "time": "03:00"},
		state: map[string]any{"checked": 1766480000, "total": 3, "security": 1, "packages": []string{"libc6", "tzdata", "frr"}, "reboot": true,
			"run": map[string]any{"id": 1, "trigger": "manual", "kind": "all", "by": "alice", "asked": 1766480000, "start": 1766480010, "end": 1766480100,
				"phase": "failed", "error": "apt could not install the updates: E: Sub-process /usr/bin/dpkg returned an error code (1)",
				"installed": []string{}, "output": []string{"dpkg: error processing package frr (--configure):", "E: Sub-process /usr/bin/dpkg returned an error code (1)"}}}}
	api.more = m.answer
	return b, api, m, csrf
}

// System, Maintenance, Updates (D374): the waiting updates, Check Now,
// Install Updates (a superuser, a confirmation and the password), the
// last update with its error and apt's last lines, and the schedule.
func TestMaintenanceUpdatesTab(t *testing.T) {
	b, api, m, csrf := newMaint(t)
	body := b.do("GET", "/maintenance/updates", nil, "").Body.String()
	for _, want := range []string{
		`<a href="/maintenance/updates" aria-current="page"><svg class="icon"><use href="#i-config"/></svg>Maintenance</a>`,
		`<a href="/maintenance/updates" aria-current="page">Updates</a>`, `<a href="/maintenance/power">Restart and Shut Down</a>`,
		"<code>libc6</code>", "A restart of the gateway is necessary", `href="/maintenance/power"`,
		`<button class="quiet" type="submit" name="do" value="check">Check Now</button>`,
		`<button type="submit" name="do" value="install">Install Updates</button>`, `name="confirm" value="1" data-seg-yes`, `name="password" type="password"`,
		"failed", "E: Sub-process /usr/bin/dpkg returned an error code (1)", "dpkg: error processing package frr",
		`<input type="checkbox" name="enabled" value="1"`, `<input type="radio" name="install" value="security" checked`,
		`<input type="radio" name="restart" value="no" checked`, "Debian's security repository", "the product's own repository",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the Updates tab lacks %q", want)
		}
	}
	// The menu: Maintenance in System; Backups and Gateway Bundle are its tabs (D384).
	if i, j := strings.Index(body, `<div class="group">System</div>`), strings.Index(body, `<a href="/maintenance/updates" aria-current="page">`); i < 0 || j < i ||
		!strings.Contains(body, `<a href="/system/backups">Backups</a>`) || !strings.Contains(body, `<a href="/system/bundle">Gateway Bundle</a>`) {
		t.Error("Maintenance is not in System, or Backups and Gateway Bundle are not its tabs")
	}

	// The schedule: saved into the candidate, the defaults as no value.
	form := url.Values{"csrf": {csrf}, "do": {"save"}, "enabled": {"1"}, "schedule": {"weekly"}, "weekday": {"sunday"}, "time": {"03:30"}, "install": {"security"}, "restart": {"when-necessary"}}
	w := b.do("POST", "/maintenance/updates", form, own)
	if want := `PUT /api/v1/updates {"enabled":true,"schedule":"weekly","weekday":"sunday","time":"03:30","restart":"when-necessary"}`; w.Code != http.StatusSeeOther || m.sent[len(m.sent)-1] != want {
		t.Fatalf("%d sent %q", w.Code, m.sent)
	}
	if !strings.Contains(b.do("GET", w.Header().Get("Location"), nil, "").Body.String(), "It takes effect when you commit.") {
		t.Error("no notice")
	}
	// Check Now.
	b.do("POST", "/maintenance/updates", url.Values{"csrf": {csrf}, "do": {"check"}}, own)
	if m.sent[len(m.sent)-1] != "POST /api/v1/updates/check {}" {
		t.Fatalf("check: %q", m.sent)
	}
	// Install Updates: not without the confirmation.
	n := len(m.sent)
	w = b.do("POST", "/maintenance/updates", url.Values{"csrf": {csrf}, "do": {"install"}, "password": {"right"}}, own)
	if len(m.sent) != n || !strings.Contains(w.Body.String(), "Select Yes to confirm") {
		t.Fatalf("installed without the confirmation: %q", m.sent)
	}
	w = b.do("POST", "/maintenance/updates", url.Values{"csrf": {csrf}, "do": {"install"}, "confirm": {"1"}, "password": {"right"}}, own)
	if m.sent[len(m.sent)-1] != `POST /api/v1/updates/install {"password":"right"}` || !strings.Contains(w.Body.String(), "The update started.") {
		t.Fatalf("install: %q", m.sent)
	}
	// A refusal is shown.
	m.refuse = "gw2 installs updates now, or is not back with its tunnels up yet. Wait until it is back."
	if w = b.do("POST", "/maintenance/updates", url.Values{"csrf": {csrf}, "do": {"install"}, "confirm": {"1"}, "password": {"right"}}, own); !strings.Contains(w.Body.String(), "gw2 installs updates now") {
		t.Error("the refusal is not shown")
	}
	m.refuse = ""

	// An admin: the schedule, Check Now, no Install Updates.
	api.role = "admin"
	body = b.do("GET", "/maintenance/updates", nil, "").Body.String()
	if strings.Contains(body, `value="install"`) || !strings.Contains(body, `value="check"`) || !strings.Contains(body, "Only a superuser can install updates") {
		t.Error("an admin sees Install Updates")
	}
	// Read-only: neither button, and the schedule cannot be changed.
	api.role = "read-only"
	body = b.do("GET", "/maintenance/updates", nil, "").Body.String()
	if strings.Contains(body, `value="check"`) || strings.Contains(body, `value="save"`) {
		t.Error("read-only can act")
	}

	// A run in progress: the page refreshes itself and says so.
	api.role = "superuser"
	m.state["run"] = map[string]any{"id": 2, "trigger": "schedule", "kind": "security", "asked": 1766480000, "start": 1766480010, "phase": "running"}
	body = b.do("GET", "/maintenance/updates", nil, "").Body.String()
	// The script reloads it (D386): a meta refresh threw away what was typed
	// in the schedule, and left the sub-tab.
	if !strings.Contains(body, `data-reload-every="15"`) || strings.Contains(body, `http-equiv="refresh"`) || !strings.Contains(body, "installs now") {
		t.Error("a run in progress")
	}
	js := b.do("GET", "/static/form.js", nil, "").Body.String()
	for _, want := range []string{"data-reload-every", "defaultValue", "defaultChecked", "location.replace("} {
		if !strings.Contains(js, want) {
			t.Errorf("form.js lacks %q", want)
		}
	}
	// In a cluster: the order, and the other member's state.
	m.state["order"] = "This gateway installs updates first. gw2 installs its updates when this gateway is back and its tunnels are up."
	m.state["peer"] = map[string]any{"name": "gw2", "seen": 1766480000, "member": map[string]any{"waiting": 4, "security": 2,
		"run": map[string]any{"trigger": "follow", "after": "gw1", "kind": "all", "phase": "done", "asked": 1766480000, "tunnels_up": 1766480500}}}
	body = b.do("GET", "/maintenance/updates", nil, "").Body.String()
	for _, want := range []string{"This gateway installs updates first.", "gw2", "4 updates wait, 2 of them security updates"} {
		if !strings.Contains(body, want) {
			t.Errorf("the cluster part lacks %q", want)
		}
	}
	// D388: the old kernels that a run removed.
	m.state["run"] = map[string]any{"id": 3, "trigger": "schedule", "kind": "security", "asked": 1766480000, "start": 1766480010, "end": 1766480090, "phase": "done",
		"installed": []string{"linux-image-6.12.122+deb13-amd64 (new) 6.12.122-1"}, "removed": []string{"linux-image-6.12.107+deb13-amd64", "linux-image-6.12.116+deb13-amd64"}}
	body = b.do("GET", "/maintenance/updates", nil, "").Body.String()
	if !strings.Contains(body, "<th>Removed (old kernels)</th><td><code>linux-image-6.12.107&#43;deb13-amd64</code><br><code>linux-image-6.12.116&#43;deb13-amd64</code><br></td>") {
		t.Errorf("the run does not show the kernels that it removed:\n%s", body[strings.Index(body, "<th>State</th>"):])
	}
}

// System, Maintenance, Restart and Shut Down (D374): a superuser, a
// confirmation and the password; the warning; the member the buttons act
// on, and none when the Gateway bar picks the other member.
func TestMaintenancePowerTab(t *testing.T) {
	b, api, m, csrf := newMaint(t)
	body := b.do("GET", "/maintenance/power", nil, "").Body.String()
	for _, want := range []string{`<a href="/maintenance/power" aria-current="page">Restart and Shut Down</a>`,
		`<button class="danger" type="submit" name="do" value="restart">Restart</button>`, `<button class="danger" type="submit" name="do" value="shutdown">Shut Down</button>`,
		"All tunnels of gw1 stop", "the other member takes the cluster addresses", `name="confirm" value="1" data-seg-yes`} {
		if !strings.Contains(body, want) {
			t.Errorf("the tab lacks %q", want)
		}
	}
	n := len(m.sent)
	b.do("POST", "/maintenance/power", url.Values{"csrf": {csrf}, "do": {"restart"}, "password": {"right"}}, own)
	if len(m.sent) != n {
		t.Fatal("restarted without the confirmation")
	}
	w := b.do("POST", "/maintenance/power", url.Values{"csrf": {csrf}, "do": {"restart"}, "confirm": {"1"}, "password": {"right"}}, own)
	if m.sent[len(m.sent)-1] != `POST /api/v1/system/power {"action":"restart","password":"right"}` || !strings.Contains(w.Body.String(), "The gateway restarts in a few seconds.") {
		t.Fatalf("restart: %q", m.sent)
	}
	b.do("POST", "/maintenance/power", url.Values{"csrf": {csrf}, "do": {"shutdown"}, "confirm": {"1"}, "password": {"right"}}, own)
	if m.sent[len(m.sent)-1] != `POST /api/v1/system/power {"action":"shutdown","password":"right"}` {
		t.Fatalf("shutdown: %q", m.sent)
	}
	// In a cluster: the page names the member; with the other member
	// picked in the Gateway bar, it has no buttons and says where to go.
	m.members = []map[string]any{{"uuid": "u1", "name": "gw1", "own": true}, {"uuid": "u2", "name": "gw2"}}
	m.editing = "u1"
	if body = b.do("GET", "/maintenance/power", nil, "").Body.String(); !strings.Contains(body, "These buttons act on <strong>gw1</strong>") {
		t.Error("the member is not named")
	}
	m.editing = "u2"
	body = b.do("GET", "/maintenance/power", nil, "").Body.String()
	if strings.Contains(body, `value="restart"`) || !strings.Contains(body, "log in to the web interface of gw2") {
		t.Error("the other member picked: buttons shown")
	}
	n = len(m.sent)
	b.do("POST", "/maintenance/power", url.Values{"csrf": {csrf}, "do": {"restart"}, "confirm": {"1"}, "password": {"right"}}, own)
	if len(m.sent) != n {
		t.Error("the other member picked: the restart was sent")
	}
	// An admin: no buttons.
	m.editing, api.role = "u1", "admin"
	if body = b.do("GET", "/maintenance/power", nil, "").Body.String(); strings.Contains(body, `value="restart"`) || !strings.Contains(body, "Only a superuser") {
		t.Error("an admin sees the buttons")
	}
}

// The Overview's note of waiting updates leads to the Updates tab.
func TestTheOverviewLeadsToTheUpdates(t *testing.T) {
	b, _, _, _ := newMaint(t)
	body := b.do("GET", "/status", nil, "").Body.String()
	if !strings.Contains(body, `<a href="/maintenance/updates">`) || strings.Contains(body, "use <code>apt upgrade</code>") {
		t.Errorf("the Overview:\n%s", body)
	}
}

// form.js shows a check box in a form as two buttons and hides the box
// itself. A box that the browser must see checked ("required") then stops
// the form, with no message: Restart, Shut Down and Install Updates did
// nothing (D386). The gateway checks the confirmation itself.
func TestNoRequiredBoxIsHidden(t *testing.T) {
	re := regexp.MustCompile(`<input type="checkbox"[^>]*\brequired\b`)
	files, err := fs.Glob(assets, "assets/*.html")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	for _, f := range files {
		b, err := fs.ReadFile(assets, f)
		if err != nil {
			t.Fatal(err)
		}
		if m := re.Find(b); m != nil {
			t.Errorf("%s: %s", f, m)
		}
	}
}
