// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

// System › Users, the page of one user and Your Settings (D382), in place
// of the Accounts page (D362, D381).

// otherRoles are the roles that do not manage accounts.
var otherRoles = []string{"admin", "operator", "read-only", "auditor"}

// whoPart is the bottom of the menu: the link to your own settings.
func whoPart(t *testing.T, page string) string {
	t.Helper()
	i := strings.Index(page, `<div class="who">`)
	if i < 0 {
		t.Fatal("no bottom of the menu")
	}
	return page[i : i+strings.Index(page[i:], "</div>")]
}

// The menu entry Users is in the System group, for a superuser only; it
// holds Authentication and Login Page as tabs (D383). The name at the
// bottom of the menu opens Your Settings.
func TestUsersMenuEntry(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	page := b.do("GET", "/status", nil, "").Body.String()
	entry := `<a href="/users"><svg class="icon"><use href="#i-users"/></svg>Users</a>`
	system, users := strings.Index(page, `<div class="group">System</div>`), strings.Index(page, entry)
	if users < 0 || system < 0 || users < system {
		t.Errorf("no menu entry Users in System (%d %d)", system, users)
	}
	if strings.Contains(page, `<use href="#i-key"/></svg>Authentication</a>`) || strings.Contains(page, `</svg>Login Page</a>`) {
		t.Error("the menu still has Authentication or Login Page")
	}
	for _, path := range []string{"/users", "/users/edit?name=bob", "/users/edit?name=bob&sub=keys"} {
		if page := b.do("GET", path, nil, "").Body.String(); !strings.Contains(page, `<a href="/users" aria-current="page"><svg class="icon"><use href="#i-users"/></svg>Users</a>`) {
			t.Errorf("%s: the menu entry Users is not marked", path)
		}
	}
	if who := whoPart(t, page); !strings.Contains(who, `<a href="/settings"><svg class="icon"><use href="#i-users"/></svg>alice</a>`) {
		t.Errorf("the name at the bottom does not open Your Settings: %s", who)
	}
	if who := whoPart(t, b.do("GET", "/settings", nil, "").Body.String()); !strings.Contains(who, `<a href="/settings" aria-current="page">`) {
		t.Errorf("the name at the bottom is not marked on Your Settings: %s", who)
	}
	for _, role := range append([]string{"superuser"}, otherRoles...) {
		api.role = role
		for _, path := range []string{"/status", "/settings"} {
			page := b.do("GET", path, nil, "").Body.String()
			if strings.Contains(page, "/accounts") || strings.Contains(page, "/account/") {
				t.Errorf("%s, %s: a link to the old address", role, path)
			}
			if has := strings.Contains(page, `href="/users"`); has != (role == "superuser") {
				t.Errorf("%s, %s: the menu entry Users shown %v", role, path, has)
			}
		}
	}
}

// The list: each name opens the user's page; no button changes an account
// in the list; Add a user and Allow a name are folded sections.
func TestUsersList(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	w := b.do("GET", "/users", nil, "")
	page := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(page, "<title>Users · ") || !strings.Contains(page, "<h1>Users</h1>") {
		t.Fatalf("%d %s", w.Code, page)
	}
	if !strings.Contains(page, `<th>Name</th><th>Source</th><th>Role</th><th>Two-step login</th><th class="num">SSH keys</th><th>State</th>`) {
		t.Error("the columns of the list")
	}
	row := func(name string) string {
		i := strings.Index(page, `<tr><td><a href="/users/edit?name=`+url.QueryEscape(name)+`"><strong>`+name+`</strong></a>`)
		if i < 0 {
			t.Errorf("no row with a link for %s", name)
			return ""
		}
		return page[i : i+strings.Index(page[i:], "</tr>")]
	}
	for name, wants := range map[string][]string{
		"alice":         {"(you)", "<td>Local</td>", "<td>superuser</td>", `<span class="state up">set up</span>`, "<td>ok</td>", `<td class="num">1</td>`},
		"bob":           {"<td>operator</td>", "logins from 198.51.100.7 refused until", "logins from the gateway itself (sudo) refused until", "logins from new addresses wait until", "no SSH"},
		"gf":            {"no password yet", `<td class="num">0</td>`},
		"dora@lab.test": {"<td>LDAP</td>", "no SSH"},
	} {
		r := row(name)
		for _, want := range wants {
			if !strings.Contains(r, want) {
				t.Errorf("%s: no %q in %s", name, want, r)
			}
		}
	}
	if strings.Contains(row("bob"), "(you)") || strings.Contains(page, ">locked<") {
		t.Error("(you) on another, or a lock")
	}
	for _, not := range []string{`value="delete"`, `value="reset-mfa"`, `value="role"`, `value="password"`, `name="fingerprint"`, "data-subtabs", "Your theme", "Your password</legend>"} {
		if strings.Contains(page, not) {
			t.Errorf("the list has %q", not)
		}
	}
	add := formFrom(t, page, `<summary class="addbutton">Add User</summary>`)
	for _, want := range []string{`action="/users"`, `name="name"`, `<select name="role">`, `name="password"`, `name="own_password"`, `value="create">Add account</button>`} {
		if !strings.Contains(add, want) {
			t.Errorf("Add a user: no %q", want)
		}
	}
	allow := formFrom(t, page, "<summary>Allow a name at a RADIUS or TACACS+ server</summary>")
	if !strings.Contains(allow, `action="/users"`) || !strings.Contains(allow, `value="allow"`) || !strings.Contains(allow, `name="own_password"`) {
		t.Errorf("Allow a name: %s", allow)
	}
	body := b.do("POST", "/users", url.Values{"csrf": {csrf}, "action": {"create"}, "name": {"carol"}, "role": {"admin"}, "password": {"a long enough passphrase"}, "own_password": {"right"}}, own).Body.String()
	if !strings.Contains(api.gone, `"action":"create"`) || !strings.Contains(api.gone, `"name":"carol"`) || !strings.Contains(body, "The account is added") || !strings.Contains(body, "<h1>Users</h1>") {
		t.Errorf("%s\n%s", api.gone, body)
	}
	if body := b.do("POST", "/users", url.Values{"csrf": {csrf}, "action": {"create"}, "name": {"carol"}, "role": {"admin"}, "password": {"a long enough passphrase"}, "own_password": {"wrong"}}, own).Body.String(); !strings.Contains(body, "type the password of your account again") {
		t.Errorf("a wrong password: %s", body)
	}
	body = b.do("POST", "/users", url.Values{"csrf": {csrf}, "action": {"allow"}, "name": {"rita@branch"}, "own_password": {"right"}}, own).Body.String()
	if !strings.Contains(api.gone, `"action":"allow"`) || !strings.Contains(body, "The gateway accepts this name now") {
		t.Errorf("%s\n%s", api.gone, body)
	}
	// That sshd takes none of the keys is said on the list too (D366).
	if strings.Contains(page, "nobody can log in over SSH") {
		t.Error("a problem is said where there is none")
	}
	api.sshProblem = "others may write to / <x>: chmod go-w /"
	if page := b.do("GET", "/users", nil, ""); !strings.Contains(page.Body.String(), "At this time, nobody can log in over SSH with these keys: others may write to / &lt;x&gt;: chmod go-w /") {
		t.Error("the SSH problem is not on the list")
	}
}

// userTabs are the sub-tabs of the page of one user.
func userTabs(name string) []tabOfPage {
	n := url.QueryEscape(name)
	return []tabOfPage{{"general", "/users/edit?name=" + n, "General"}, {"keys", "/users/edit?name=" + n + "&amp;sub=keys", "SSH Keys"}}
}

// The page of one user: General (role, password, two-step login, delete)
// and SSH Keys, on sub-tabs. Each form goes to the address of that user.
func TestUserPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	w := b.do("GET", "/users/edit?name=bob", nil, "")
	page := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(page, "<title>User bob · ") || !strings.Contains(page, "<h1>User bob</h1>") || !strings.Contains(page, `<a href="/users">Users</a>`) {
		t.Fatalf("%d %s", w.Code, page)
	}
	checkSubTabs(t, "bob", page, "Parts of the user", userTabs("bob"), "general")
	inPart(t, "bob", page, "data-subpanel", "general", `<select name="role" aria-label="Role of bob">`, `value="role">Set the role</button>`,
		`value="password">Set password</button>`, `name="own_password"`, `value="reset-mfa">Reset two-step login</button>`, `value="delete">Delete the account</button>`,
		"logins from 198.51.100.7 refused until", "logins from new addresses wait until")
	inPart(t, "bob", page, "data-subpanel", "keys", "Only a superuser can log in over SSH")
	if strings.Count(page, `action="/users/edit?name=bob"`) < 4 || strings.Contains(page, `action="/accounts`) || strings.Contains(page, `name="name"`) {
		t.Error("a form of bob's page does not go to bob's address, or names the account in a field")
	}
	if strings.Contains(page, `value="add"`) || strings.Contains(page, "SHA256:a96xwy/1mxC") {
		t.Error("bob, an operator, is offered a key, or has another's")
	}
	for sub, open := range map[string]string{"keys": "keys", "general": "general", "nonsense": "general"} {
		checkSubTabs(t, "bob ?sub="+sub, b.do("GET", "/users/edit?name=bob&sub="+sub, nil, "").Body.String(), "Parts of the user", userTabs("bob"), open)
	}
	// Your own account: no Delete, and your password is on Your Settings.
	page = b.do("GET", "/users/edit?name=alice", nil, "").Body.String()
	checkSubTabs(t, "alice", page, "Parts of the user", userTabs("alice"), "general")
	if general := partOf(page, "data-subpanel", "general"); strings.Contains(general, `value="delete"`) || strings.Contains(page, `value="password"`) || !strings.Contains(general, `<a href="/settings">Your Settings</a>`) {
		t.Error("alice's own page: a Delete or a password form, or no way to Your Settings")
	}
	// An admin of a directory: the server gives the password and the role.
	page = b.do("GET", "/users/edit?name=dora%40lab.test", nil, "").Body.String()
	checkSubTabs(t, "dora", page, "Parts of the user", userTabs("dora@lab.test"), "general")
	general := partOf(page, "data-subpanel", "general")
	if strings.Contains(general, `name="role"`) || strings.Contains(general, `name="password"`) || !strings.Contains(general, "LDAP") ||
		!strings.Contains(general, `value="reset-mfa"`) || !strings.Contains(general, `value="delete"`) {
		t.Errorf("dora: %s", general)
	}
	if !strings.Contains(partOf(page, "data-subpanel", "keys"), "a Linux account cannot have this name") {
		t.Error("dora: why no SSH is not said")
	}
	// No such account.
	if w := b.do("GET", "/users/edit?name=nobody", nil, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "There is no account with the name nobody.") {
		t.Errorf("no such account: %d", w.Code)
	}
	// What is a button asks for one's own password in a step of its own
	// (D363), and stays on the page of that user.
	for action, what := range map[string]string{"role": "Give bob the role admin", "reset-mfa": "Reset the second factor of bob"} {
		form := url.Values{"csrf": {csrf}, "action": {action}, "role": {"admin"}}
		body := b.do("POST", "/users/edit?name=bob", form, own).Body.String()
		again := formFrom(t, body, "<h2>"+what+"</h2>")
		if !strings.Contains(body, `action="/users/edit?name=bob"`) || !strings.Contains(again, `name="own_password"`) || strings.Contains(body, "type the password of your account again") ||
			!strings.Contains(body, `<a class="button quiet" href="/users/edit?name=bob">Cancel</a>`) || !strings.Contains(body, "<h1>User bob</h1>") {
			t.Fatalf("%s: the password is not asked for: %s", action, body)
		}
		form.Set("own_password", "wrong")
		if body := b.do("POST", "/users/edit?name=bob", form, own).Body.String(); !strings.Contains(body, "<h2>"+what+"</h2>") || !strings.Contains(body, "type the password of your account again") {
			t.Fatalf("%s with a wrong password: %s", action, body)
		}
		form.Set("own_password", "right")
		body = b.do("POST", "/users/edit?name=bob", form, own).Body.String()
		if strings.Contains(body, "<h2>"+what+"</h2>") || !strings.Contains(body, `role="status"`) || !strings.Contains(body, "<h1>User bob</h1>") || !strings.Contains(api.gone, `"name":"bob"`) {
			t.Fatalf("%s with the password: %s", action, body)
		}
		checkSubTabs(t, action, body, "Parts of the user", userTabs("bob"), "general")
	}
	// The account is the one of the address, never one of a field.
	body := b.do("POST", "/users/edit?name=gf", url.Values{"csrf": {csrf}, "action": {"password"}, "name": {"bob"}, "password": {"a long enough passphrase"}, "own_password": {"right"}}, own).Body.String()
	if !strings.Contains(api.gone, `"action":"password"`) || !strings.Contains(api.gone, `"name":"gf"`) || !strings.Contains(body, "The password is set.") || !strings.Contains(body, "<h1>User gf</h1>") {
		t.Errorf("%s\n%s", api.gone, body)
	}
	// Delete: back to the list, which says so.
	w = b.do("POST", "/users/edit?name=bob", url.Values{"csrf": {csrf}, "action": {"delete"}, "sure": {"1"}}, own)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/users?done=deleted" || !strings.Contains(api.gone, `"action":"delete"`) || !strings.Contains(api.gone, `"name":"bob"`) {
		t.Errorf("delete: %d %s %s", w.Code, w.Header().Get("Location"), api.gone)
	}
	if body := b.do("GET", "/users?done=deleted", nil, "").Body.String(); !strings.Contains(body, "The account is deleted.") {
		t.Error("the list does not say that the account is deleted")
	}
	// A new role of one's own ends the session.
	if w := b.do("POST", "/users/edit?name=alice", url.Values{"csrf": {csrf}, "action": {"role"}, "role": {"admin"}, "own_password": {"right"}}, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Errorf("own role: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// The SSH keys of one user, on the user's SSH Keys sub-tab (D362): that
// user's keys only, and adding one takes the password again.
func TestUserSSHKeys(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/users/edit?name=alice&sub=keys", nil, "").Body.String()
	checkSubTabs(t, "alice's keys", page, "Parts of the user", userTabs("alice"), "keys")
	inPart(t, "alice's keys", page, "data-subpanel", "keys", "<h2>SSH keys</h2>", "laptop &lt;1&gt;", "SHA256:a96xwy/1mxC", `action="/users/keys?name=alice"`,
		`value="delete">Remove</button>`, "<summary>Add an SSH key</summary>", `value="add">Add key</button>`, "ssh-keygen -t ed25519", `name="password"`)
	if keys := partOf(page, "data-subpanel", "keys"); strings.Contains(keys, "<select") || strings.Contains(keys, `name="name"`) || strings.Contains(keys, "bob") || strings.Contains(keys, "gf") {
		t.Error("the keys of alice name another account, or let you select one")
	}
	page = b.do("GET", "/users/edit?name=gf&sub=keys", nil, "").Body.String()
	inPart(t, "gf's keys", page, "data-subpanel", "keys", "no key, so no login over SSH", `action="/users/keys?name=gf"`, `value="add"`)
	if strings.Contains(page, "SHA256:a96xwy/1mxC") || strings.Contains(page, "laptop &lt;1&gt;") {
		t.Error("gf's page shows alice's key")
	}
	// That sshd takes none of them is said (D366).
	if strings.Contains(page, "nobody can log in over SSH") {
		t.Error("a problem is said where there is none")
	}
	api.sshProblem = "others may write to / <x>: chmod go-w /"
	if page := b.do("GET", "/users/edit?name=gf&sub=keys", nil, "").Body.String(); !strings.Contains(partOf(page, "data-subpanel", "keys"), "At this time, nobody can log in over SSH with these keys: others may write to / &lt;x&gt;: chmod go-w /") {
		t.Errorf("%s", page)
	}
	api.sshProblem = ""
	const key = "ssh-ed25519 AAAAC3 me@here"
	add := func(password, text string) string {
		// A field "name" does not choose the account: the address does.
		return b.do("POST", "/users/keys?name=gf", url.Values{"csrf": {csrf}, "action": {"add"}, "name": {"alice"}, "key": {text}, "key_name": {"my desk"}, "password": {password}}, own).Body.String()
	}
	// What was typed stays, the password does not; the page is gf's keys.
	body := add("wrong", key)
	if !strings.Contains(body, "the password of your account is not correct") || !strings.Contains(body, ">"+key+"</textarea>") || !strings.Contains(body, `value="my desk"`) || strings.Contains(body, "wrong") ||
		!strings.Contains(body, "<h1>User gf</h1>") || !strings.Contains(api.gone, `"name":"gf"`) {
		t.Errorf("%s\n%s", api.gone, body)
	}
	checkSubTabs(t, "a key refused", body, "Parts of the user", userTabs("gf"), "keys")
	if body := add("right", "hello"); !strings.Contains(body, "this is not a public key") {
		t.Errorf("%s", body)
	}
	body = add("right", key)
	if !strings.Contains(body, "The key is added. gf can log in through SSH with this key.") || strings.Contains(body, key) || !strings.Contains(api.gone, `"key_name":"my desk"`) || !strings.Contains(api.gone, `"name":"gf"`) {
		t.Errorf("%s\n%s", api.gone, body)
	}
	checkSubTabs(t, "a key added", body, "Parts of the user", userTabs("gf"), "keys")
	body = b.do("POST", "/users/keys?name=alice", url.Values{"csrf": {csrf}, "action": {"delete"}, "fingerprint": {"SHA256:a96xwy/1mxC"}}, own).Body.String()
	if !strings.Contains(body, "The key is removed") || !strings.Contains(api.gone, `"fingerprint":"SHA256:a96xwy/1mxC"`) || !strings.Contains(api.gone, `"name":"alice"`) {
		t.Errorf("%s\n%s", api.gone, body)
	}
	checkSubTabs(t, "a key removed", body, "Parts of the user", userTabs("alice"), "keys")
	if w := b.do("POST", "/users/keys?name=alice", url.Values{"action": {"delete"}, "fingerprint": {"SHA256:a96xwy/1mxC"}}, own); w.Code != http.StatusForbidden {
		t.Errorf("without the form's token: %d", w.Code)
	}
}

// Your Settings: your theme, your password and what the gateway knows of
// your account, for every role.
func TestYourSettings(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	theme := ""
	api.more = func(method, path string, body any) (int, any, bool) {
		if path != "/api/v1/session/theme" {
			return 0, nil, false
		}
		theme = body.(map[string]string)["theme"]
		if theme == "nonsense" {
			return 400, map[string]string{"error": "bad_request", "message": "no such theme"}, true
		}
		return 200, map[string]bool{"ok": true}, true
	}
	for _, role := range append([]string{"superuser"}, otherRoles...) {
		api.role = role
		w := b.do("GET", "/settings", nil, "")
		page := w.Body.String()
		if w.Code != http.StatusOK || !strings.Contains(page, "<title>Your Settings · ") || !strings.Contains(page, "<h1>Your Settings</h1>") {
			t.Errorf("%s: %d", role, w.Code)
			continue
		}
		for _, want := range []string{`<tr><th scope="row">Name</th><td><strong>alice</strong></td></tr>`, `<tr><th scope="row">Role</th><td>` + role + `</td></tr>`,
			`<tr><th scope="row">Source</th><td>Local</td></tr>`, "Your theme</legend>", "Your password</legend>", `action="/settings/theme"`, `action="/settings/password"`, `name="old"`} {
			if !strings.Contains(page, want) {
				t.Errorf("%s: no %q", role, want)
			}
		}
		if strings.Contains(page, "data-subtabs") || strings.Contains(page, `<h1>Users</h1>`) || strings.Contains(page, "<strong>bob</strong>") {
			t.Errorf("%s: sub-tabs, or the accounts of others", role)
		}
		// A superuser sees the second factor and the SSH keys of the
		// account, with the way to them.
		super := strings.Contains(page, `<tr><th scope="row">Two-step login</th><td><span class="state up">set up</span></td></tr>`) &&
			strings.Contains(page, `<a href="/users/edit?name=alice&amp;sub=keys">1 key</a>`)
		if super != (role == "superuser") {
			t.Errorf("%s: two-step login and keys shown %v", role, super)
		}
	}
	api.role = "superuser"
	// Your password.
	pw := func(path, old, again string) string {
		return b.do("POST", path, url.Values{"csrf": {csrf}, "old": {old}, "new": {"a brand new passphrase"}, "again": {again}}, own).Body.String()
	}
	if body := pw("/settings/password", "right", "something else here"); !strings.Contains(body, "The two entries of the new password are not the same.") || !strings.Contains(body, "<h1>Your Settings</h1>") {
		t.Errorf("%s", body)
	}
	if body := pw("/settings/password", "wrong", "a brand new passphrase"); !strings.Contains(body, "current password is not correct") {
		t.Errorf("%s", body)
	}
	if body := pw("/settings/password", "right", "a brand new passphrase"); api.gone != "password a brand new passphrase" || !strings.Contains(body, "Your password is changed.") || !strings.Contains(body, "<h1>Your Settings</h1>") {
		t.Errorf("%s\n%s", api.gone, body)
	}
	// Your theme.
	if w := b.do("POST", "/settings/theme", url.Values{"csrf": {csrf}, "theme": {"forest"}}, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/settings" || theme != "forest" {
		t.Errorf("theme: %d %s %s", w.Code, w.Header().Get("Location"), theme)
	}
	if body := b.do("POST", "/settings/theme", url.Values{"csrf": {csrf}, "theme": {"nonsense"}}, own).Body.String(); !strings.Contains(body, "no such theme") || !strings.Contains(body, "<h1>Your Settings</h1>") {
		t.Errorf("%s", body)
	}
	if w := b.do("POST", "/settings/theme", url.Values{"theme": {"forest"}}, own); w.Code != http.StatusForbidden {
		t.Errorf("without the form's token: %d", w.Code)
	}
	// An admin of a server outside the gateway has no password here.
	api.role, api.source = "admin", "ldap"
	page := b.do("GET", "/settings", nil, "").Body.String()
	if strings.Contains(page, `action="/settings/password"`) || !strings.Contains(page, "The gateway does not keep your password.") || !strings.Contains(page, `<tr><th scope="row">Source</th><td>LDAP</td></tr>`) {
		t.Errorf("an LDAP admin: %s", page)
	}
}

// The old address of the Accounts page and its forms (D362, D381) still
// work: a page opens Users or Your Settings, a form does what it did.
func TestAccountsAddressMoved(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	if w := b.do("GET", "/accounts", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Errorf("without a login: %d %s", w.Code, w.Header().Get("Location"))
	}
	csrf := b.in()
	to := func(path string) string {
		w := b.do("GET", path, nil, "")
		if w.Code != http.StatusSeeOther {
			t.Errorf("%s: %d", path, w.Code)
		}
		return w.Header().Get("Location")
	}
	for path, want := range map[string]string{"/accounts": "/users", "/accounts?sub=accounts": "/users", "/accounts?sub=keys": "/users", "/accounts?sub=you": "/settings"} {
		if got := to(path); got != want {
			t.Errorf("superuser, %s: to %s, want %s", path, got, want)
		}
	}
	for _, role := range otherRoles {
		api.role = role
		for _, path := range []string{"/accounts", "/accounts?sub=keys", "/accounts?sub=you"} {
			if got := to(path); got != "/settings" {
				t.Errorf("%s, %s: to %s", role, path, got)
			}
		}
	}
	api.role = "superuser"
	// The forms of before.
	body := b.do("POST", "/accounts", url.Values{"csrf": {csrf}, "action": {"create"}, "name": {"carol"}, "role": {"admin"}, "password": {"a long enough passphrase"}, "own_password": {"right"}}, own).Body.String()
	if !strings.Contains(api.gone, `"name":"carol"`) || !strings.Contains(body, "The account is added") || !strings.Contains(body, "<h1>Users</h1>") {
		t.Errorf("create: %s", body)
	}
	body = b.do("POST", "/accounts", url.Values{"csrf": {csrf}, "action": {"reset-mfa"}, "name": {"bob"}, "own_password": {"right"}}, own).Body.String()
	if !strings.Contains(api.gone, `"action":"reset-mfa"`) || !strings.Contains(api.gone, `"name":"bob"`) || !strings.Contains(body, "The second factor is reset.") || !strings.Contains(body, "<h1>User bob</h1>") {
		t.Errorf("reset-mfa: %s", body)
	}
	body = b.do("POST", "/accounts/keys", url.Values{"csrf": {csrf}, "action": {"add"}, "name": {"gf"}, "key": {"ssh-ed25519 AAAAC3 me@here"}, "password": {"right"}}, own).Body.String()
	if !strings.Contains(api.gone, `"name":"gf"`) || !strings.Contains(body, "The key is added.") {
		t.Errorf("a key: %s", body)
	}
	checkSubTabs(t, "a key, old address", body, "Parts of the user", userTabs("gf"), "keys")
	body = b.do("POST", "/account/password", url.Values{"csrf": {csrf}, "old": {"right"}, "new": {"a brand new passphrase"}, "again": {"a brand new passphrase"}}, own).Body.String()
	if api.gone != "password a brand new passphrase" || !strings.Contains(body, "<h1>Your Settings</h1>") {
		t.Errorf("own password: %s", body)
	}
	api.more = func(method, path string, body any) (int, any, bool) {
		return 200, map[string]bool{"ok": true}, path == "/api/v1/session/theme"
	}
	if w := b.do("POST", "/account/theme", url.Values{"csrf": {csrf}, "theme": {"dusk"}}, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/settings" {
		t.Errorf("own theme: %d %s", w.Code, w.Header().Get("Location"))
	}
}

// Only a superuser manages accounts, as the API decides (isSuper): another
// role gets 403 on every page and form of Users, and the gateway is not
// asked.
func TestUsersForbidden(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	for _, role := range otherRoles {
		api.role = role
		for _, path := range []string{"/users", "/users/edit?name=bob", "/users/edit?name=bob&sub=keys"} {
			w := b.do("GET", path, nil, "")
			body := w.Body.String()
			if w.Code != http.StatusForbidden || !strings.Contains(body, "Only a superuser can manage the accounts.") || !strings.Contains(body, `<a href="/settings">Your Settings</a>`) ||
				strings.Contains(body, "<strong>bob</strong>") || strings.Contains(body, "<form method=\"post\" action=\"/users") {
				t.Errorf("%s, %s: %d", role, path, w.Code)
			}
		}
		for _, post := range []struct {
			path string
			form url.Values
		}{
			{"/users", url.Values{"action": {"create"}, "name": {"eve"}, "role": {"superuser"}, "password": {"a long enough passphrase"}, "own_password": {"right"}}},
			{"/users/edit?name=bob", url.Values{"action": {"role"}, "role": {"superuser"}, "own_password": {"right"}}},
			{"/users/keys?name=alice", url.Values{"action": {"add"}, "key": {"ssh-ed25519 AAAAC3 me@here"}, "password": {"right"}}},
			{"/accounts", url.Values{"action": {"create"}, "name": {"eve"}, "role": {"superuser"}, "password": {"a long enough passphrase"}, "own_password": {"right"}}},
			{"/accounts/keys", url.Values{"action": {"delete"}, "name": {"alice"}, "fingerprint": {"SHA256:a96xwy/1mxC"}}},
		} {
			post.form.Set("csrf", csrf)
			api.calls = nil
			w := b.do("POST", post.path, post.form, own)
			if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "Only a superuser can manage the accounts.") {
				t.Errorf("%s, POST %s: %d", role, post.path, w.Code)
			}
			for _, c := range api.calls {
				if strings.Contains(c, "/api/v1/accounts") {
					t.Errorf("%s, POST %s: the gateway was asked: %s", role, post.path, c)
				}
			}
		}
	}
}

// Authentication and Login Page are tabs of Users (D383): Users | Authentication
// | Login Page; the menu has no entries of their own, and Users is the current
// entry on all three.
func TestUsersTabs(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	for path, current := range map[string]string{"/users": "/users", "/authentication/ldap": "/authentication/ldap", "/authentication/radius": "/authentication/ldap",
		"/authentication/tacacs": "/authentication/ldap", "/system/login-page": "/system/login-page"} {
		page := b.do("GET", path, nil, "").Body.String()
		if !strings.Contains(page, `<nav class="tabs" aria-label="Parts of Users">`) {
			t.Errorf("%s: no tabs of Users", path)
			continue
		}
		for _, tab := range []string{`/users">Users</a>`, `/authentication/ldap">Authentication</a>`, `/system/login-page">Login Page</a>`} {
			href := strings.SplitN(tab, `"`, 2)[0]
			if !strings.Contains(page, `<a href="`+href+`" aria-current="page">`+strings.SplitN(tab, `>`, 2)[1]) && !strings.Contains(page, `<a href="`+tab) {
				t.Errorf("%s: no tab %s", path, tab)
			}
		}
		if !strings.Contains(page, `<a href="`+current+`" aria-current="page">`) {
			t.Errorf("%s: the tab %s is not marked as open", path, current)
		}
		if !strings.Contains(page, "<h1>Users</h1>") {
			t.Errorf("%s: the heading is not Users", path)
		}
		menu := page[strings.Index(page, `aria-label="Sections"`):]
		menu = menu[:strings.Index(menu, "</nav>")]
		if strings.Contains(menu, ">Authentication</a>") || strings.Contains(menu, ">Login Page</a>") {
			t.Errorf("%s: the menu still has Authentication or Login Page", path)
		}
		if !regexp.MustCompile(`<a href="/users" aria-current="page"><svg class="icon"><use href="#i-users"/></svg>Users</a>`).MatchString(menu) {
			t.Errorf("%s: Users is not the current entry of the menu", path)
		}
	}
}

// Backups and Gateway Bundle are tabs of Maintenance (D384): Updates |
// Restart and Shut Down | Backups | Gateway Bundle; the menu has no entries
// of their own, and Maintenance is the current entry on all four.
func TestMaintenanceTabs(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	tabs := map[string]string{"/maintenance/updates": "Updates", "/maintenance/power": "Restart and Shut Down", "/system/backups": "Backups", "/system/bundle": "Gateway Bundle"}
	for path, name := range tabs {
		page := b.do("GET", path, nil, "").Body.String()
		if !strings.Contains(page, `<nav class="tabs" aria-label="Parts of Maintenance">`) || !strings.Contains(page, "<h1>Maintenance</h1>") {
			t.Errorf("%s: no tabs of Maintenance, or the heading is not Maintenance", path)
			continue
		}
		for p, n := range tabs {
			if !strings.Contains(page, `<a href="`+p+`">`+n+`</a>`) && !strings.Contains(page, `<a href="`+p+`" aria-current="page">`+n+`</a>`) {
				t.Errorf("%s: no tab %s", path, n)
			}
		}
		if !strings.Contains(page, `<a href="`+path+`" aria-current="page">`+name+`</a>`) {
			t.Errorf("%s: its tab is not marked as open", path)
		}
		menu := page[strings.Index(page, `aria-label="Sections"`):]
		menu = menu[:strings.Index(menu, "</nav>")]
		if strings.Contains(menu, "</svg>Backups</a>") || strings.Contains(menu, "</svg>Gateway Bundle</a>") {
			t.Errorf("%s: the menu still has Backups or Gateway Bundle", path)
		}
		if !strings.Contains(menu, `<a href="/maintenance/updates" aria-current="page">`) {
			t.Errorf("%s: Maintenance is not the current entry of the menu", path)
		}
	}
}

// Monitoring is a branch of the System group with Logs, Alerts and History
// (D385). Alerts is no tab of Management now and has its own heading.
func TestMonitoringBranch(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	for path, leaf := range map[string]string{"/logs/audit": "/logs", "/management/alerts": "/management/alerts", "/changes/history": "/changes/history"} {
		w := b.do("GET", path, nil, "")
		page := w.Body.String()
		at := strings.Index(page, `aria-label="Sections"`)
		if at < 0 {
			t.Errorf("%s: %d, no menu: %.200s", path, w.Code, page)
			continue
		}
		menu := page[at:]
		menu = menu[:strings.Index(menu, "</nav>")]
		branch := regexp.MustCompile(`(?s)<details class="branch" data-menu="monitoring" open><summary><svg class="icon"><use href="#i-clock"/></svg>Monitoring</summary>\s*` +
			`<a class="leaf" href="/logs"[^>]*>Logs</a>\s*<a class="leaf" href="/management/alerts"[^>]*>Alerts</a>\s*<a class="leaf" href="/changes/history"[^>]*>History</a>\s*</details>`)
		if !branch.MatchString(menu) {
			t.Errorf("%s: no branch Monitoring with Logs, Alerts and History", path)
		}
		if strings.Index(menu, `<div class="group">System</div>`) > strings.Index(menu, `data-menu="monitoring"`) {
			t.Errorf("%s: Monitoring is not in System", path)
		}
		if !strings.Contains(menu, `<a class="leaf" href="`+leaf+`" aria-current="page">`) {
			t.Errorf("%s: its leaf is not marked", path)
		}
		if strings.Contains(menu, `</svg>Logs</a>`) || strings.Contains(menu, `</svg>History</a>`) {
			t.Errorf("%s: Logs or History is still an entry of its own", path)
		}
	}
	page := b.do("GET", "/management/alerts", nil, "").Body.String()
	if !strings.Contains(page, "<h1>Alerts</h1>") || strings.Contains(page, `aria-label="Parts of Management"`) {
		t.Error("Alerts has no heading of its own, or still the tabs of Management")
	}
	page = b.do("GET", "/management/names", nil, "").Body.String()
	i := strings.Index(page, `aria-label="Parts of Management"`)
	if i < 0 {
		t.Fatal("Management has no tabs")
	}
	if tabs := page[i : i+strings.Index(page[i:], "</nav>")]; strings.Contains(tabs, `>Alerts</a>`) {
		t.Error("Management still has a tab Alerts")
	}
}
