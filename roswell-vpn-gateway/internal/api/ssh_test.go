// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/totp"
)

// Public keys made for these tests; their private keys were thrown away.
const (
	laptopKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop"
	deskKey   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJec= bob ecdsa"
	laptopFP  = "SHA256:a96xwy/1mxCkzh3a8nYle8f7Mg1H4L0hTxRb+1xta8I"
)

// auditLog collects what is logged during a test.
func auditLog(t *testing.T) *bytes.Buffer {
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

// ssh asks what vgw-auth asks for sshd's PAM service, after sshd accepted a
// key: first for the account, then, with the key, for the session.
func (e *env) ssh(name, key string) map[string]any {
	e.t.Helper()
	// As on every gateway: a superuser of its own is there (D364).
	if known, _ := e.s.Accounts.HasSuperuser(); !known {
		e.create("boss", accounts.RoleSuperuser)
	}
	f := strings.Fields(key)
	var out map[string]any
	for _, body := range []map[string]string{{"step": "account"}, {"step": "session", "key": "publickey " + strings.Join(f[:2], " ") + "\n"}} {
		body["service"], body["name"], body["from"] = "sshd", name, "198.51.100.9"
		code, answer := e.call(0, "POST", "/local/v1/ssh", "", body)
		if code != 200 {
			e.t.Fatalf("%s: %d %v", name, code, answer)
		}
		if out = answer; out["result"] != "ok" {
			break
		}
	}
	return out
}

func (e *env) local(want int, body map[string]string) map[string]any {
	e.t.Helper()
	code, out := e.call(0, "POST", "/local/v1/accounts", "", body)
	if code != want {
		e.t.Fatalf("%v: %d %v", body, code, out)
	}
	return out
}

// SSH by key (D362): sshd verified the key; the gateway says whether the
// account may log in now, and writes who came in, and with which key.
func TestLoginByKey(t *testing.T) {
	e := setup(t)
	configBackend(e)
	buf := auditLog(t)
	for name, role := range map[string]string{"alice": accounts.RoleSuperuser, "bob": accounts.RoleSuperuser, "adam": accounts.RoleAdmin} {
		e.create(name, role)
	}
	e.local(200, map[string]string{"op": "key-add", "name": "alice", "key": laptopKey})
	if out := e.ssh("alice", laptopKey); out["result"] != "ok" || out["role"] != "superuser" {
		t.Fatalf("%v", out)
	}
	if want := "audit: alice from 198.51.100.9: ssh: accepted, role superuser, key alice@laptop (" + laptopFP + ")\n"; !strings.Contains(buf.String(), want) {
		t.Errorf("no line %q in\n%s", want, buf.String())
	}
	for what, c := range map[string][2]string{
		"another key":              {"alice", deskKey},
		"another superuser":        {"bob", laptopKey},
		"an admin":                 {"adam", laptopKey},
		"an account that was shut": {"gone", laptopKey},
		"a certificate":            {"alice", "ssh-ed25519-cert-v01@openssh.com AAAA"},
	} {
		// The same answer for each: why is for the log alone.
		if out := e.ssh(c[0], c[1]); !reflect.DeepEqual(out, map[string]any{"result": "no"}) {
			t.Errorf("%s: %v", what, out)
		}
		if !strings.Contains(buf.String(), "audit: "+c[0]+" from 198.51.100.9: ssh refused: ") {
			t.Errorf("%s: not in the log:\n%s", what, buf.String())
		}
	}
	if code, out := e.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": "session", "name": "alice"}); code != 200 || out["result"] != "no" {
		t.Errorf("without a word of the key: %d %v", code, out)
	}
	// Refused before the client is let in, where that is known.
	for name, want := range map[string]string{"alice": "ok", "bob": "no", "adam": "no", "gone": "no"} {
		if _, out := e.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": "account", "name": name}); out["result"] != want {
			t.Errorf("%s, the account alone: %v", name, out)
		}
	}
	// At once, whatever the file sshd reads says still.
	for _, c := range []struct {
		what   string
		change func()
	}{
		{"the key removed", func() {
			e.local(200, map[string]string{"op": "key-delete", "name": "alice", "fingerprint": laptopFP})
		}},
		{"demoted", func() {
			if err := e.s.Accounts.SetRole("alice", accounts.RoleAdmin); err != nil {
				t.Fatal(err)
			}
		}},
		{"deleted", func() { e.local(200, map[string]string{"op": "delete", "name": "alice"}) }},
	} {
		// A superuser with the key, whatever was done before.
		if err := e.s.Accounts.SetRole("alice", accounts.RoleSuperuser); err != nil {
			t.Fatal(err)
		}
		e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "key-add", "name": "alice", "key": laptopKey})
		if out := e.ssh("alice", laptopKey); out["result"] != "ok" {
			t.Fatalf("before %s: %v", c.what, out)
		}
		c.change()
		if out := e.ssh("alice", laptopKey); out["result"] != "no" {
			t.Errorf("%s: %v", c.what, out)
		}
	}
	if code, _ := e.call(webUID, "POST", "/local/v1/ssh", "", map[string]string{"step": "account"}); code != http.StatusForbidden {
		t.Errorf("the web server asked: %d", code)
	}
}

// A superuser of a directory is asked about there at each login by key, as
// the web sessions are every few minutes: the key alone must not outlive
// the account in the directory (D362).
func TestADirectorysAdminLogsInByKey(t *testing.T) {
	e, d := withDirectory(t, false)
	if code, out := login(e, "dora", dirPW); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	e.local(200, map[string]string{"op": "key-add", "name": "dora", "key": laptopKey})
	if out := e.ssh("dora", laptopKey); out["result"] != "ok" {
		t.Fatalf("%v", out)
	}
	d.down = true
	if out := e.ssh("dora", laptopKey); out["result"] != "ok" {
		t.Errorf("a directory that does not answer shut its admin out: %v", out)
	}
	d.down = false
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		b, _ := json.Marshal(control.AdminAuth{LDAP: &control.LDAPAuth{Enabled: true, Servers: []string{"ldap.lab.test"}, BaseDN: "dc=lab,dc=test", LoginAttribute: "uid",
			Roles: []control.LDAPRole{{Group: "cn=staff,ou=groups,dc=lab,dc=test", Role: accounts.RoleReadOnly}}}})
		return &control.Response{OK: true, Text: string(b)}, nil
	}
	if out := e.ssh("dora", laptopKey); out["result"] != "no" {
		t.Errorf("no superuser in the directory any more: %v", out)
	}
}

// sudo asks the password of the gateway's account, as before.
func TestSudoLogin(t *testing.T) {
	e := setup(t)
	configBackend(e)
	for name, role := range map[string]string{"alice": accounts.RoleSuperuser, "newbie": accounts.RoleSuperuser, "oscar": accounts.RoleOperator, "adam": accounts.RoleAdmin} {
		e.create(name, role)
	}
	e.loginFully("alice")
	ask := func(service, name, password string) any {
		t.Helper()
		code, out := e.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": "password", "service": service, "name": name, "password": password})
		if code != 200 {
			t.Fatalf("%s: %d %v", name, code, out)
		}
		return out["result"]
	}
	// sudo -i has a PAM service of its own in Debian 13; sudo asks no code,
	// and an account with no second factor yet may use it.
	for _, c := range [][3]string{{"sudo", "alice", "ok"}, {"sudo-i", "alice", "ok"}, {"sudo", "newbie", "ok"}, {"sudo", "oscar", "no"}, {"sudo", "adam", "no"}, {"sudo", "debian", "skip"}} {
		if got := ask(c[0], c[1], pw); got != c[2] {
			t.Errorf("%s, %s: %v, want %s", c[0], c[1], got, c[2])
		}
	}
	// Typing errors hours apart never add up, whatever was right between them;
	// nor do those before a right one (D364).
	for i := 0; i < 2*accounts.MaxFailures; i++ {
		ask("sudo", "alice", "a typing error")
		if got := ask("sudo", "alice", pw); got != "ok" {
			t.Fatalf("after %d typing errors, a right password after each: %v", i+1, got)
		}
	}
	// Wrong passwords hold up that account alone, not every admin's sudo.
	for i := 0; i < SourceFailures+1; i++ {
		ask("sudo", []string{"newbie", "oscar"}[i%2], "wrong-password!")
	}
	if ask("sudo", "newbie", pw) != "no" || ask("sudo", "alice", pw) != "ok" {
		t.Error("the limits of sudo")
	}
}

// While sshd still runs with the settings of a release before 1.12, which a
// failed step of the upgrade leaves in force as a whole, the gateway's
// accounts log in as they did: password, then code (D364). sshd with the
// settings of now never asks this.
func TestSSHWithTheSettingsOfBefore(t *testing.T) {
	e := setup(t)
	configBackend(e)
	for name, role := range map[string]string{"alice": accounts.RoleSuperuser, "newbie": accounts.RoleSuperuser, "adam": accounts.RoleAdmin} {
		e.create(name, role)
	}
	_, secret := e.loginFully("alice")
	e.loginFully("adam")
	ask := func(body map[string]string) map[string]any {
		t.Helper()
		// The helper of 1.11 sends every field, empty ones too.
		for _, f := range []string{"step", "service", "name", "password", "from", "ticket", "code"} {
			if _, ok := body[f]; !ok {
				body[f] = ""
			}
		}
		code, out := e.call(0, "POST", "/local/v1/ssh", "", body)
		if code != 200 {
			t.Fatalf("%v: %d %v", body, code, out)
		}
		return out
	}
	const from = "198.51.100.9"
	login := func(name, password, code string) map[string]any {
		t.Helper()
		out := ask(map[string]string{"step": "password", "service": "sshd", "name": name, "password": password, "from": from})
		if out["result"] != "code" {
			return out
		}
		if out["role"] != nil {
			t.Errorf("%s: let in by the password alone: %v", name, out)
		}
		return ask(map[string]string{"step": "code", "service": "sshd", "name": name, "from": from, "ticket": out["ticket"].(string), "code": code})
	}
	e.now = e.now.Add(2 * totp.Period)
	code := func() string { return totp.Code(secret, totp.Step(e.now)) }
	if out := login("alice", pw, "000000"); out["result"] != "no" {
		t.Errorf("a wrong code: %v", out)
	}
	if out := login("alice", pw, code()); out["result"] != "ok" || out["role"] != "superuser" {
		t.Errorf("password and code: %v", out)
	}
	if out := login("alice", pw, code()); out["result"] != "no" {
		t.Errorf("the same code again: %v", out)
	}
	for name, want := range map[string]string{"newbie": "no", "adam": "no", "debian": "skip"} {
		if out := login(name, pw, code()); out["result"] != want {
			t.Errorf("%s: %v", name, out)
		}
	}
	if len(e.s.sessions) != 2 {
		t.Errorf("%d sessions are left", len(e.s.sessions))
	}
	if out := ask(map[string]string{"step": "code", "service": "sshd", "name": "alice", "from": from, "ticket": "none", "code": code()}); out["result"] != "no" {
		t.Errorf("a code without a password: %v", out)
	}
	// Wrong passwords close the address, as at the login page.
	for i := 0; i < accounts.MaxFailures; i++ {
		login("alice", "guess", "")
	}
	e.now = e.now.Add(totp.Period)
	if out := login("alice", pw, code()); out["result"] != "no" {
		t.Errorf("after %d wrong passwords: %v", accounts.MaxFailures, out)
	}
	if _, out := e.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": "password", "service": "sudo", "name": "alice", "password": pw, "ticket": "", "code": ""}); out["result"] != "ok" {
		t.Errorf("sudo, asked by the helper of 1.11: %v", out)
	}
}

// The keys through the API: a superuser's alone, the password again to add
// one, and what is wrong with a key in words (D362).
func TestKeysThroughTheAPI(t *testing.T) {
	e := setup(t)
	configBackend(e)
	e.create("alice", accounts.RoleSuperuser)
	e.create("adam", accounts.RoleAdmin)
	alice, _ := e.loginFully("alice")
	adam, _ := e.loginFully("adam")
	post := func(tok string, body map[string]string) (int, map[string]any) {
		t.Helper()
		return e.call(webUID, "POST", "/api/v1/accounts/keys", tok, body)
	}
	add := map[string]string{"action": "add", "name": "alice", "key": laptopKey, "password": pw}
	if code, _ := post(adam, add); code != 403 {
		t.Errorf("an admin: %d", code)
	}
	without := map[string]string{"action": "add", "name": "alice", "key": laptopKey}
	if code, out := post(alice, without); code != 403 || out["error"] != "password" {
		t.Errorf("a session alone: %d %v", code, out)
	}
	without["password"] = "not the password"
	if code, out := post(alice, without); code != 403 || out["error"] != "password" {
		t.Errorf("a wrong password: %d %v", code, out)
	}
	if code, out := post(alice, map[string]string{"action": "add", "name": "alice", "key": "-----BEGIN OPENSSH PRIVATE KEY-----", "password": pw}); code != 400 || !strings.Contains(out["message"].(string), "private key") {
		t.Errorf("a private key: %d %v", code, out)
	}
	if code, out := post(alice, map[string]string{"action": "add", "name": "adam", "key": deskKey, "password": pw}); code != 400 || !strings.Contains(out["message"].(string), "only a superuser") {
		t.Errorf("for an admin: %d %v", code, out)
	}
	add["key_name"] = "my laptop"
	if code, out := post(alice, add); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	_, out := e.call(webUID, "GET", "/api/v1/accounts", alice, nil)
	list := out["accounts"].([]any)
	if a := list[0].(map[string]any); a["ssh"] != false || len(a["ssh_keys"].([]any)) != 0 {
		t.Errorf("adam: %v", a)
	}
	a := list[1].(map[string]any)
	keys := a["ssh_keys"].([]any)
	if a["ssh"] != true || len(keys) != 1 {
		t.Fatalf("alice: %v", a)
	}
	if k := keys[0].(map[string]any); k["name"] != "my laptop" || k["kind"] != "Ed25519" || k["fingerprint"] != laptopFP {
		t.Errorf("%v", k)
	}
	if code, out := post(alice, map[string]string{"action": "delete", "name": "alice", "fingerprint": laptopFP}); code != 200 {
		t.Errorf("%d %v", code, out)
	}
	if out := e.ssh("alice", laptopKey); out["result"] != "no" {
		t.Errorf("after the removal: %v", out)
	}
}

// What vgwd finds in the home directory of the wizard's admin is stored
// and reported back in the same exchange, and what cannot be stored does
// not come again (D362).
func TestKeysOfAHomeDirectoryAreStored(t *testing.T) {
	e := setup(t)
	buf := auditLog(t)
	e.create("admin", accounts.RoleSuperuser)
	var reports []control.AccountsReport
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		var rep control.AccountsReport
		if err := json.Unmarshal([]byte(r.Text), &rep); err != nil {
			t.Fatal(err)
		}
		reports = append(reports, rep)
		var reply control.AccountsReply
		if len(reports) == 1 {
			reply.HomeKeys = map[string][]string{"admin": {laptopKey, deskKey, "ssh-rsa AAAA"}, "gone": {laptopKey}}
		}
		reply.LoginsReady = len(reports) > 1
		reply.KeysUnread = "chmod go-w /"
		b, _ := json.Marshal(reply)
		return &control.Response{OK: true, Text: string(b)}, nil
	}
	if out := e.local(200, map[string]string{"op": "list"}); out["ssh_ready"] != false {
		t.Errorf("%v", out)
	}
	if _, err := e.s.AccountsSync(); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 2 || len(reports[1].Adopted) != 2 || strings.Count(string(reports[1].Keys), "admin") != 2 {
		t.Fatalf("%d reports: %+v", len(reports), reports)
	}
	if out := e.local(200, map[string]string{"op": "list"}); out["ssh_ready"] != true || out["ssh_problem"] != "chmod go-w /" {
		t.Errorf("%v", out)
	}
	if n := strings.Count(buf.String(), "is the gateway's account's now"); n != 2 || strings.Count(buf.String(), "was not taken over") != 2 {
		t.Errorf("the log:\n%s", buf.String())
	}
	if out := e.ssh("admin", deskKey); out["result"] != "ok" {
		t.Errorf("%v", out)
	}
}

// A key that cannot be stored at the moment is asked for again: the
// gateway's rules apply to the account only once it is (D364).
func TestAKeyOfAHomeDirectoryThatCannotBeStoredNow(t *testing.T) {
	e := setup(t)
	buf := auditLog(t)
	e.create("admin", accounts.RoleSuperuser)
	db, err := sql.Open("sqlite3", "file:"+e.db)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TRIGGER full BEFORE INSERT ON ssh_keys BEGIN SELECT RAISE(FAIL, 'database or disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	home := map[string][]string{"admin": {laptopKey}, "gone": {deskKey}}
	for i := 0; i < 3; i++ {
		if done := e.s.adoptKeys(home); !reflect.DeepEqual(done, []string{"gone"}) {
			t.Fatalf("done with %v", done)
		}
	}
	if n := strings.Count(buf.String(), "disk is full"); n != 1 {
		t.Errorf("said %d times:\n%s", n, buf.String())
	}
	if _, err := db.Exec(`DROP TRIGGER full`); err != nil {
		t.Fatal(err)
	}
	if done := e.s.adoptKeys(map[string][]string{"admin": {laptopKey}}); len(done) != 1 || len(must(e.s.Accounts.Keys("admin"))) != 1 {
		t.Errorf("done with %v", done)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

// An account store that was lost and made anew knows nobody: a login by key
// is not refused for it, as without an answer (D364). The key came from the
// file that vgwd wrote while there were accounts.
func TestLoginByKeyWithoutAnyAccount(t *testing.T) {
	e := setup(t)
	configBackend(e)
	ask := func(step string) (int, any) {
		code, out := e.call(0, "POST", "/local/v1/ssh", "", map[string]string{"step": step, "service": "sshd", "name": "admin", "key": "publickey " + laptopKey})
		return code, out["result"]
	}
	for _, who := range []string{"nobody", "dora"} {
		if who == "dora" {
			if _, err := e.s.Accounts.External("dora", accounts.RoleSuperuser, accounts.SourceLDAP); err != nil {
				t.Fatal(err)
			}
		}
		for _, step := range []string{"account", "session"} {
			if code, result := ask(step); code != http.StatusInternalServerError || result != nil {
				t.Errorf("%s, with %s in the store: %d %v", step, who, code, result)
			}
		}
	}
	e.create("alice", accounts.RoleSuperuser)
	if code, result := ask("account"); code != 200 || result != "no" {
		t.Errorf("with a superuser: %d %v", code, result)
	}
}

// Accounts of the other member come with their keys, or, from a release
// before 1.12, without, which leaves the keys here alone (D362).
func TestAccountsComeWithTheirKeys(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleSuperuser)
	e.local(200, map[string]string{"op": "key-add", "name": "alice", "key": laptopKey})
	other, err := accounts.Open(filepath.Join(t.TempDir(), "other.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	data, _, err := e.s.Accounts.Export()
	if err == nil {
		_, err = other.Import(data)
	}
	if err != nil {
		t.Fatal(err)
	}
	var give *control.AccountsReply
	var last control.AccountsReport
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		last = control.AccountsReport{}
		_ = json.Unmarshal([]byte(r.Text), &last)
		reply := control.AccountsReply{}
		if give != nil {
			reply, give = *give, nil
		}
		b, _ := json.Marshal(reply)
		return &control.Response{OK: true, Text: string(b)}, nil
	}
	take := func(withKeys bool) {
		t.Helper()
		give = &control.AccountsReply{Revision: 5}
		give.Take, _, _ = other.Export()
		if give.WithKeys = withKeys; withKeys {
			give.TakeKeys, _ = other.ExportKeys()
		}
		if _, err := e.s.AccountsSync(); err != nil || last.Took != 5 || last.TookError != "" {
			t.Fatalf("%v %+v", err, last)
		}
	}
	take(false)
	if out := e.ssh("alice", laptopKey); out["result"] != "ok" {
		t.Errorf("from a release that knows no keys: %v", out)
	}
	take(true)
	if out := e.ssh("alice", laptopKey); out["result"] != "no" {
		t.Errorf("the other member has no key: %v", out)
	}
}
