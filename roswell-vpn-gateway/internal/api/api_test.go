// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/filterrender"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/totp"
)

const (
	pw     = "correct horse battery"
	webUID = 991
)

type env struct {
	db  string // the account store's file
	t   *testing.T
	s   *Server
	h   http.Handler
	now time.Time
}

func setup(t *testing.T) *env {
	db := filepath.Join(t.TempDir(), "a.db")
	st, err := accounts.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{t: t, db: db, now: time.Unix(1700000000, 0)}
	st.Now = func() time.Time { return e.now }
	st.Iterations = 1000 // the real count makes the tests slow
	e.s = &Server{Accounts: st, WebUID: webUID, Now: func() time.Time { return e.now },
		Backend: func(r control.Request) (*control.Response, error) {
			return &control.Response{OK: true, Text: "answer to " + r.Op}, nil
		}}
	e.h = e.s.Handler()
	return e
}

// call sends a request as a given user and returns the status and the body.
func (e *env) call(uid uint32, method, path, token string, body any) (int, map[string]any) {
	e.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, path, &buf)
	r = r.WithContext(WithPeer(r.Context(), uid))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	out := map[string]any{}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func (e *env) create(name, role string) {
	e.t.Helper()
	if code, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "create", "name": name, "role": role, "password": pw}); code != 200 {
		e.t.Fatalf("create: %d %v", code, out)
	}
}

// loginFully logs a new account in, setting its second factor up, and
// returns the token and the secret.
func (e *env) loginFully(name string) (string, []byte) {
	e.t.Helper()
	code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": name, "password": pw})
	if code != 200 || out["next"] != "enrol" {
		e.t.Fatalf("login: %d %v", code, out)
	}
	tok := out["token"].(string)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(out["secret"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	code, out = e.call(webUID, "POST", "/api/v1/login/enrol", tok, map[string]string{"code": totp.Code(secret, totp.Step(e.now))})
	if code != 200 {
		e.t.Fatalf("enrol: %d %v", code, out)
	}
	// A new token once both factors are given (D293); the old one is gone.
	if out["token"] == tok {
		e.t.Fatal("the token was not replaced after the second factor")
	}
	if c, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); c == 200 {
		e.t.Fatal("the token from before the second factor still works")
	}
	return out["token"].(string), secret
}

func TestOnlyTheWebServerAndRootAreAnswered(t *testing.T) {
	e := setup(t)
	if code, _ := e.call(1000, "GET", "/api", "", nil); code != http.StatusForbidden {
		t.Fatalf("another user got %d", code)
	}
	if code, _ := e.call(webUID, "GET", "/api", "", nil); code != 200 {
		t.Fatalf("the web server got %d", code)
	}
	// Account management is for root on the console, not for the web server.
	if code, _ := e.call(webUID, "POST", "/local/v1/accounts", "", map[string]string{"op": "list"}); code != http.StatusForbidden {
		t.Fatalf("the web server reached local account management: %d", code)
	}
}

func TestFirstLoginEnrolsASecondFactor(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleSuperuser)
	code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw})
	if code != 200 || out["next"] != "enrol" || out["secret"] == "" {
		t.Fatalf("%d %v", code, out)
	}
	tok := out["token"].(string)
	// Half-way through the login the session can do nothing.
	if code, _ := e.call(webUID, "GET", "/api/v1/status", tok, nil); code != http.StatusUnauthorized {
		t.Fatalf("status with a half-finished login: %d", code)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login/enrol", tok, map[string]string{"code": "000000"}); code == 200 {
		t.Fatal("a wrong code finished the enrolment")
	}
}

func TestLoginWithCode(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleAdmin)
	_, secret := e.loginFully("alice")
	e.now = e.now.Add(2 * totp.Period)

	code, out := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": pw})
	if code != 200 || out["next"] != "code" || out["secret"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	tok := out["token"].(string)
	if code, _ := e.call(webUID, "GET", "/api/v1/status", tok, nil); code != http.StatusUnauthorized {
		t.Fatalf("status before the code: %d", code)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login/code", tok, map[string]string{"code": "000000"}); code != http.StatusUnauthorized {
		t.Fatalf("a wrong code: %d", code)
	}
	half := tok
	code, out = e.call(webUID, "POST", "/api/v1/login/code", tok, map[string]string{"code": totp.Code(secret, totp.Step(e.now))})
	if code != 200 || out["role"] != "admin" {
		t.Fatalf("%d %v", code, out)
	}
	// The session goes on under a new token (D293).
	tok = out["token"].(string)
	if c, _ := e.call(webUID, "GET", "/api/v1/status", half, nil); c != http.StatusUnauthorized || tok == half {
		t.Fatal("the token from before the code still works")
	}
	code, out = e.call(webUID, "GET", "/api/v1/status", tok, nil)
	if code != 200 || out["ports"] != "answer to ports" || out["vpn"] != "answer to status" {
		t.Fatalf("%d %v", code, out)
	}
	// Logged out: the token is worth nothing.
	e.call(webUID, "POST", "/api/v1/logout", tok, nil)
	if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code != http.StatusUnauthorized {
		t.Fatalf("after logout: %d", code)
	}
}

func TestWrongPasswordAndUnknownNameLookTheSame(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleAdmin)
	c1, o1 := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": "wrong password here"})
	c2, o2 := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "nobody", "password": pw})
	if c1 != http.StatusUnauthorized || c1 != c2 || o1["message"] != o2["message"] {
		t.Fatalf("%d %v / %d %v", c1, o1, c2, o2)
	}
}

func TestSessionTimeouts(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	// Activity keeps it alive past the idle limit...
	for i := 0; i < 4; i++ {
		e.now = e.now.Add(IdleTimeout - time.Minute)
		if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code != 200 {
			t.Fatalf("an active session ended after %d rounds", i)
		}
	}
	// ...silence ends it.
	e.now = e.now.Add(IdleTimeout + time.Second)
	if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code != http.StatusUnauthorized {
		t.Fatal("an idle session lived on")
	}
	// And no amount of activity carries one past the absolute limit.
	tok, _ = e.loginFully2(e)
	for e2 := time.Duration(0); e2 < AbsoluteTimeout; e2 += IdleTimeout - time.Minute {
		e.now = e.now.Add(IdleTimeout - time.Minute)
		e.call(webUID, "GET", "/api/v1/session", tok, nil)
	}
	e.now = e.now.Add(IdleTimeout - time.Minute)
	if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code != http.StatusUnauthorized {
		t.Fatal("a session outlived the absolute limit")
	}
}

// loginFully2 logs in an account made for the purpose.
func (e *env) loginFully2(_ *env) (string, []byte) {
	e.create("bob", accounts.RoleAdmin)
	return e.loginFully("bob")
}

func TestAuditorSeesNoStatus(t *testing.T) {
	e := setup(t)
	e.create("carol", accounts.RoleAuditor)
	tok, _ := e.loginFully("carol")
	if code, _ := e.call(webUID, "GET", "/api/v1/status", tok, nil); code != http.StatusForbidden {
		t.Fatalf("got %d", code)
	}
}

func TestChangingAnAccountEndsItsSessions(t *testing.T) {
	e := setup(t)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	if code, out := e.call(0, "POST", "/local/v1/accounts", "", map[string]string{"op": "reset-mfa", "name": "alice"}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code != http.StatusUnauthorized {
		t.Fatal("the session survived a reset of the second factor")
	}
}

const stored = `
interfaces:
  - {label: OUT-0001, addresses: [192.0.2.1/24]}
virtual_routers: [{name: VR-01}]
tunnel_interfaces: [{id: 1, virtual_router: VR-01}]
vpn_connections:
  - name: site-b
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.3
    auth: {local: {method: psk}, peer: {method: psk}, psk: the-real-secret-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0001
`

// configBackend stands in for vgwd: it keeps one configuration and records
// what it was asked.
func configBackend(e *env) *[]control.Request {
	var asked []control.Request
	text := stored
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		asked = append(asked, r)
		switch r.Op {
		case control.OpShow:
			return &control.Response{OK: true, Text: text}, nil
		case control.OpLoad:
			text = r.Text
			return &control.Response{OK: true, Pending: true}, nil
		case control.OpCommit:
			return &control.Response{OK: true, Report: []string{"done"}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	return &asked
}

func TestConfigurationNeverShowsAKeyAndKeepsItOnSave(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	code, out := e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
	shown, _ := out["text"].(string)
	if code != 200 || strings.Contains(shown, "the-real-secret-key") || !strings.Contains(shown, config.Redacted) {
		t.Fatalf("%d\n%s", code, shown)
	}
	// Saved back with one change: vgwd gets the real key again.
	edited := strings.Replace(shown, "    peer_address: 192.0.2.3", "    comment: site-33\n    peer_address: 192.0.2.3", 1)
	code, out = e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": edited})
	if code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	last := (*asked)[len(*asked)-1]
	if last.Op != control.OpLoad || !strings.Contains(last.Text, "the-real-secret-key") || !strings.Contains(last.Text, "site-33") {
		t.Fatalf("vgwd was given:\n%s", last.Text)
	}
	// Text that is not a configuration is reported, not sent on.
	n := len(*asked)
	code, out = e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": "interfaces: [oops"})
	if code != 200 || out["saved"] != false {
		t.Fatalf("%d %v", code, out)
	}
	for _, r := range (*asked)[n:] {
		if r.Op == control.OpLoad {
			t.Fatal("text that is no configuration was sent on to vgwd")
		}
	}
}

// An admin cannot change, in the raw editor, what only a superuser's pages
// change: where admins are known and with which roles (D293). A
// superuser can.
func TestTheRawEditorKeepsSuperuserPartsToSuperusers(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	e.create("root2", accounts.RoleSuperuser)
	idp := "admin_authentication:\n  tacacs:\n    enabled: true\n    servers:\n      - evil.example\n    secret: evil-shared-key\n    roles:\n      - value: \"15\"\n        role: superuser\n"
	notice := "login_notice: hello\n"
	tok, _ := e.loginFully("alice")
	for _, add := range []string{idp, notice} {
		_, out := e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
		n := len(*asked)
		code, res := e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": out["text"].(string) + add})
		if code != 200 || res["saved"] != false || !strings.Contains(fmt.Sprint(res["problems"]), "only a superuser can change") {
			t.Fatalf("%s: %d %v", add, code, res)
		}
		for _, r := range (*asked)[n:] {
			if r.Op == control.OpLoad {
				t.Fatal("sent on to vgwd")
			}
		}
	}
	tok, _ = e.loginFully("root2")
	_, out := e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
	code, res := e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": out["text"].(string) + notice})
	if code != 200 || res["saved"] != true {
		t.Fatalf("a superuser: %d %v", code, res)
	}
}

// The history (D318): the list and a revision's text, without its keys,
// for every role that reads the configuration; loading one into the
// candidate for those that write it; a commit says who made it.
func TestHistory(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpShow && r.Which == "revisions" {
			*asked = append(*asked, r)
			return &control.Response{OK: true, Running: &control.Revision{Number: 7, By: "bob"},
				History: []control.Revision{{ID: "20261130T100000.000000000Z", Number: 6, By: "alice"}}}, nil
		}
		return inner(r)
	}
	e.create("ro", accounts.RoleReadOnly)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("ro")
	code, out := e.call(webUID, "GET", "/api/v1/config/revisions", tok, nil)
	if code != 200 || !strings.Contains(fmt.Sprint(out["history"]), "alice") || !strings.Contains(fmt.Sprint(out["running"]), "bob") {
		t.Fatalf("list: %d %v", code, out)
	}
	code, out = e.call(webUID, "GET", "/api/v1/config/revision?id=20261130T100000.000000000Z", tok, nil)
	text, _ := out["text"].(string)
	if code != 200 || strings.Contains(text, "the-real-secret-key") || !strings.Contains(text, config.Redacted) {
		t.Fatalf("revision: %d %s", code, text)
	}
	if last := (*asked)[len(*asked)-1]; last.Which != "revision" || last.Name != "20261130T100000.000000000Z" {
		t.Errorf("vgwd was asked %+v", last)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/config/load-revision", tok, map[string]string{"id": "x"}); code != http.StatusForbidden {
		t.Errorf("read-only loaded a revision: %d", code)
	}
	tok, _ = e.loginFully("alice")
	if code, out := e.call(webUID, "POST", "/api/v1/config/load-revision", tok, map[string]string{"id": "20261130T100000.000000000Z"}); code != 200 || out["ok"] != true {
		t.Fatalf("load: %d %v", code, out)
	}
	lastOf := func(op string) control.Request {
		for i := len(*asked) - 1; i >= 0; i-- {
			if (*asked)[i].Op == op {
				return (*asked)[i]
			}
		}
		return control.Request{}
	}
	if last := lastOf(control.OpLoadRevision); last.Name != "20261130T100000.000000000Z" {
		t.Errorf("vgwd was asked %+v", last)
	}
	e.call(webUID, "POST", "/api/v1/config/commit", tok, nil)
	if last := lastOf(control.OpCommit); last.By != "alice" {
		t.Errorf("a commit does not say who: %+v", last)
	}
}

// Loading a revision is not a way around the superuser's parts (D293,
// D318): an admin may not load one that differs in them; a superuser may.
func TestLoadRevisionKeepsSuperuserParts(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpShow && r.Which == "revision" {
			return &control.Response{OK: true, Text: stored + "login_notice: an old notice\n"}, nil
		}
		return inner(r)
	}
	e.create("alice", accounts.RoleAdmin)
	e.create("root2", accounts.RoleSuperuser)
	tok, _ := e.loginFully("alice")
	n := len(*asked)
	code, out := e.call(webUID, "POST", "/api/v1/config/load-revision", tok, map[string]string{"id": "20261130T100000.000000000Z"})
	if code != 200 || out["ok"] == true || !strings.Contains(fmt.Sprint(out["problems"]), "only a superuser can change") {
		t.Fatalf("an admin: %d %v", code, out)
	}
	for _, r := range (*asked)[n:] {
		if r.Op == control.OpLoadRevision {
			t.Fatal("sent on to vgwd")
		}
	}
	tok, _ = e.loginFully("root2")
	if code, out := e.call(webUID, "POST", "/api/v1/config/load-revision", tok, map[string]string{"id": "20261130T100000.000000000Z"}); code != 200 || out["ok"] != true {
		t.Fatalf("a superuser: %d %v", code, out)
	}
}

func TestRolesOnConfiguration(t *testing.T) {
	e := setup(t)
	configBackend(e)
	for name, role := range map[string]string{"ro": accounts.RoleReadOnly, "op": accounts.RoleOperator, "au": accounts.RoleAuditor} {
		e.create(name, role)
		tok, _ := e.loginFully(name)
		read, _ := e.call(webUID, "GET", "/api/v1/config/running", tok, nil)
		wantRead := 200
		if role == accounts.RoleAuditor {
			wantRead = http.StatusForbidden
		}
		if read != wantRead {
			t.Errorf("%s reading: %d", role, read)
		}
		for _, c := range []struct{ method, path string }{
			{"PUT", "/api/v1/config/candidate"}, {"POST", "/api/v1/config/commit"}, {"POST", "/api/v1/config/discard"}, {"POST", "/api/v1/labels"},
		} {
			if code, _ := e.call(webUID, c.method, c.path, tok, map[string]string{}); code != http.StatusForbidden {
				t.Errorf("%s %s %s: %d", role, c.method, c.path, code)
			}
		}
	}
	e.create("adm", accounts.RoleAdmin)
	tok, _ := e.loginFully("adm")
	if code, out := e.call(webUID, "POST", "/api/v1/config/commit", tok, nil); code != 200 || out["ok"] != true {
		t.Fatalf("admin commit: %d %v", code, out)
	}
}

func TestVPNConnections(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")

	code, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	conn := out["connections"].([]any)[0].(map[string]any)
	if conn["name"] != "site-b" || conn["psk"] != config.Redacted || conn["enabled"] != true || conn["proxy_id_family"] != "ipv4" {
		t.Fatalf("%v", conn)
	}
	// What a form offers: the Outside interface with its addresses, and
	// the Tunnel Interface with who has taken it.
	o := out["outside"].([]any)[0].(map[string]any)
	if o["label"] != "OUT-0001" || o["addresses"].([]any)[0] != "192.0.2.1" {
		t.Fatalf("%v", o)
	}
	tun := out["tunnel_interfaces"].([]any)[0].(map[string]any)
	if tun["label"] != "TUN-0001" || tun["used_by"] != "site-b" {
		t.Fatalf("%v", tun)
	}
	if len(out["ike_profiles"].([]any)) == 0 {
		t.Fatal("no profiles offered")
	}

	// Changed and sent back with the placeholder: the key is kept.
	conn["enabled"] = false
	code, out = e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, conn)
	if code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	sent := (*asked)[len(*asked)-1].Text
	for _, want := range []string{"the-real-secret-key", "192.0.2.3", "enabled: false"} {
		if !strings.Contains(sent, want) {
			t.Fatalf("vgwd was not given %q:\n%s", want, sent)
		}
	}
	// Several addresses go as an array, and come back as one (D300).
	// Another peer takes its key with it (D363).
	conn["peer_address"], conn["psk"] = []any{"192.0.2.44", "192.0.2.45"}, "the-key-of-that-peer"
	conn["peer_id_type"], conn["peer_id"] = "fqdn", "peer.example.net"
	if code, out = e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, conn); code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if sent = (*asked)[len(*asked)-1].Text; !strings.Contains(sent, "peer_address:\n") || !strings.Contains(sent, "- 192.0.2.45") {
		t.Fatalf("vgwd was not given the list:\n%s", sent)
	}
	conn["peer_address"], conn["psk"] = "192.0.2.44", config.Redacted
	// A new one needs its key.
	conn["name"] = "new-one"
	if code, out = e.call(webUID, "PUT", "/api/v1/vpn/new-one", tok, conn); out["saved"] != false {
		t.Fatalf("a VPN Connection without a key was saved: %d %v", code, out)
	}
	conn["psk"] = "a-freshly-typed-key"
	if code, out = e.call(webUID, "PUT", "/api/v1/vpn/new-one", tok, conn); out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if sent = (*asked)[len(*asked)-1].Text; !strings.Contains(sent, "a-freshly-typed-key") || !strings.Contains(sent, "the-key-of-that-peer") {
		t.Fatalf("one of the two keys is missing:\n%s", sent)
	}
	// The name in the address must be the name in the body.
	if code, _ = e.call(webUID, "PUT", "/api/v1/vpn/other", tok, conn); code != http.StatusBadRequest {
		t.Fatalf("got %d", code)
	}
	if code, _ = e.call(webUID, "DELETE", "/api/v1/vpn/new-one", tok, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if sent = (*asked)[len(*asked)-1].Text; strings.Contains(sent, "new-one") {
		t.Fatal("not deleted")
	}
	if code, _ = e.call(webUID, "DELETE", "/api/v1/vpn/nothing", tok, nil); code != http.StatusNotFound {
		t.Fatalf("got %d", code)
	}

	// Tunnel Interfaces.
	if code, out = e.call(webUID, "PUT", "/api/v1/tunnel-interfaces/7", tok, map[string]any{"virtual_router": "VR-01", "addresses": []string{"169.254.7.1/30"}}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if sent = (*asked)[len(*asked)-1].Text; !strings.Contains(sent, "id: 7") || !strings.Contains(sent, "169.254.7.1/30") {
		t.Fatalf("%s", sent)
	}
	if code, _ = e.call(webUID, "DELETE", "/api/v1/tunnel-interfaces/7", tok, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}

	// A read-only account reads and changes nothing.
	e.create("ro", accounts.RoleReadOnly)
	rtok, _ := e.loginFully("ro")
	if code, _ = e.call(webUID, "GET", "/api/v1/vpn", rtok, nil); code != 200 {
		t.Fatalf("read-only read: %d", code)
	}
	for _, c := range [][2]string{{"PUT", "/api/v1/vpn/site-b"}, {"DELETE", "/api/v1/vpn/site-b"}, {"PUT", "/api/v1/tunnel-interfaces/1"}, {"DELETE", "/api/v1/tunnel-interfaces/1"}} {
		if code, _ = e.call(webUID, c[0], c[1], rtok, conn); code != http.StatusForbidden {
			t.Errorf("read-only %s %s: %d", c[0], c[1], code)
		}
	}
}

func TestNetworkObjects(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	sent := func() string { return (*asked)[len(*asked)-1].Text }
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")

	code, out := e.call(webUID, "GET", "/api/v1/network", tok, nil)
	if code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if in := out["interfaces"].([]any)[0].(map[string]any); in["label"] != "OUT-0001" || in["addresses"].([]any)[0] != "192.0.2.1/24" {
		t.Fatalf("%v", in)
	}
	vr := out["virtual_routers"].([]any)[0].(map[string]any)
	if vr["name"] != "VR-01" || vr["interfaces"].([]any)[0] != "TUN-0001" {
		t.Fatalf("%v", vr)
	}

	// An Inside interface, and an Outside one that is sent with a Virtual
	// Router by mistake: it has none.
	if code, out = e.call(webUID, "PUT", "/api/v1/interfaces/IN-0001", tok, map[string]any{"label": "IN-0001", "virtual_router": "VR-01", "addresses": []string{"10.1.0.1/24"}, "gateways": []string{}}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if !strings.Contains(sent(), "label: IN-0001") || !strings.Contains(sent(), "10.1.0.1/24") {
		t.Fatalf("%s", sent())
	}
	e.call(webUID, "PUT", "/api/v1/interfaces/OUT-0002", tok, map[string]any{"label": "OUT-0002", "virtual_router": "VR-01", "addresses": []string{"198.51.100.1/24"}, "gateways": []string{"198.51.100.254"}})
	c, _ := config.Parse([]byte(sent()))
	if in := c.Interface("OUT-0002"); in == nil || in.VirtualRouter != "" || in.Gateways[0] != "198.51.100.254" {
		t.Fatalf("%+v", in)
	}
	if code, _ = e.call(webUID, "DELETE", "/api/v1/interfaces/OUT-0002", tok, nil); code != 200 || strings.Contains(sent(), "OUT-0002") {
		t.Fatalf("delete: %d", code)
	}

	// A Virtual Router with a route; then without it.
	body := map[string]any{"name": "VR-01", "comment": "main", "static_routes": []map[string]any{{"destination": "10.9.0.0/16", "next_hop": "interface", "interface": "TUN-0001"}}}
	if code, out = e.call(webUID, "PUT", "/api/v1/virtual-routers/VR-01", tok, body); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	c, _ = config.Parse([]byte(sent()))
	if v := c.VR("VR-01"); v == nil || len(v.StaticRoutes) != 1 || v.StaticRoutes[0].Interface != "TUN-0001" || v.Comment != "main" {
		t.Fatalf("%+v", v)
	}
	// Other parts of the configuration are untouched by it.
	if len(c.VPNConnections) != 1 || c.VPNConnections[0].Auth.PSK != "the-real-secret-key" {
		t.Fatal("saving a Virtual Router changed a VPN Connection")
	}
	e.call(webUID, "PUT", "/api/v1/virtual-routers/VR-02", tok, map[string]any{"name": "VR-02"})
	if code, _ = e.call(webUID, "DELETE", "/api/v1/virtual-routers/VR-02", tok, nil); code != 200 || strings.Contains(sent(), "VR-02") {
		t.Fatalf("delete: %d", code)
	}

	// Loopbacks.
	e.call(webUID, "PUT", "/api/v1/loopbacks/3", tok, map[string]any{"virtual_router": "VR-01", "addresses": []string{"10.255.0.3/32"}})
	if c, _ = config.Parse([]byte(sent())); len(c.Loopbacks) != 1 || c.Loopbacks[0].Label() != "LO-0003" {
		t.Fatalf("%+v", c.Loopbacks)
	}
	if code, _ = e.call(webUID, "DELETE", "/api/v1/loopbacks/3", tok, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}

	e.create("ro", accounts.RoleReadOnly)
	rtok, _ := e.loginFully("ro")
	for _, c := range [][2]string{{"PUT", "/api/v1/interfaces/IN-0001"}, {"DELETE", "/api/v1/interfaces/IN-0001"}, {"PUT", "/api/v1/virtual-routers/VR-01"},
		{"DELETE", "/api/v1/virtual-routers/VR-01"}, {"PUT", "/api/v1/loopbacks/1"}, {"DELETE", "/api/v1/loopbacks/1"}} {
		if code, _ = e.call(webUID, c[0], c[1], rtok, map[string]any{}); code != http.StatusForbidden {
			t.Errorf("read-only %s %s: %d", c[0], c[1], code)
		}
	}
}

func TestAccountsAreForSuperusers(t *testing.T) {
	e := setup(t)
	e.create("root1", accounts.RoleSuperuser)
	e.create("adm", accounts.RoleAdmin)
	stok, _ := e.loginFully("root1")
	atok, _ := e.loginFully("adm")

	if code, _ := e.call(webUID, "GET", "/api/v1/accounts", atok, nil); code != http.StatusForbidden {
		t.Fatalf("an admin listed the accounts: %d", code)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/accounts", atok, map[string]string{"action": "create", "name": "x", "role": "superuser", "password": pw}); code != http.StatusForbidden {
		t.Fatalf("an admin created an account: %d", code)
	}
	code, out := e.call(webUID, "GET", "/api/v1/accounts", stok, nil)
	if code != 200 || len(out["accounts"].([]any)) != 2 || out["you"] != "root1" {
		t.Fatalf("%d %v", code, out)
	}
	if code, out = e.call(webUID, "POST", "/api/v1/accounts", stok, map[string]string{"action": "create", "own_password": pw, "name": "newbie", "role": "operator", "password": pw}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/accounts", stok, map[string]string{"action": "create", "own_password": pw, "name": "newbie", "role": "operator", "password": "short"}); code == 200 {
		t.Fatal("a short password was accepted")
	}
	// Changing another account ends its sessions; one's own goes on.
	if code, _ = e.call(webUID, "POST", "/api/v1/accounts", stok, map[string]string{"action": "role", "own_password": pw, "name": "adm", "role": "read-only"}); code != 200 {
		t.Fatalf("role: %d", code)
	}
	if code, _ = e.call(webUID, "GET", "/api/v1/session", atok, nil); code != http.StatusUnauthorized {
		t.Fatal("a session survived a change of its account's role")
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/accounts", stok, map[string]string{"action": "delete", "name": "root1"}); code == 200 {
		t.Fatal("deleted the account in use")
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/accounts", stok, map[string]string{"action": "role", "own_password": pw, "name": "root1", "role": "admin"}); code == 200 {
		t.Fatal("the last superuser gave the role up")
	}
	if code, _ = e.call(webUID, "GET", "/api/v1/session", stok, nil); code != 200 {
		t.Fatal("the superuser's own session ended")
	}

	// One's own password: the present one must be right.
	if code, _ = e.call(webUID, "POST", "/api/v1/password", stok, map[string]string{"old": "not the password", "new": "a brand new passphrase"}); code != http.StatusUnauthorized {
		t.Fatalf("got %d", code)
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/password", stok, map[string]string{"old": pw, "new": "a brand new passphrase"}); code != 200 {
		t.Fatalf("got %d", code)
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "root1", "password": pw}); code != http.StatusUnauthorized {
		t.Fatal("the old password still works")
	}
}

func TestPKIThroughTheAPI(t *testing.T) {
	e := setup(t)
	var asked []control.Request
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		asked = append(asked, r)
		if r.Sub == control.PKIList {
			return &control.Response{OK: true, PKI: []control.PKIItem{{Kind: control.PKIKindCert, Name: "gw1", Subject: "CN=gw1", NotAfter: "2028-01-01"}}}, nil
		}
		return &control.Response{OK: true, Text: "-----BEGIN CERTIFICATE-----"}, nil
	}
	e.create("adm", accounts.RoleAdmin)
	e.create("ro", accounts.RoleReadOnly)
	atok, _ := e.loginFully("adm")
	rtok, _ := e.loginFully("ro")

	code, out := e.call(webUID, "GET", "/api/v1/pki", rtok, nil)
	if code != 200 || out["items"].([]any)[0].(map[string]any)["name"] != "gw1" {
		t.Fatalf("%d %v", code, out)
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/pki", rtok, map[string]any{"action": "ca-create", "name": "x"}); code != http.StatusForbidden {
		t.Fatalf("read-only created a CA: %d", code)
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/pki", rtok, map[string]any{"action": "show", "name": "gw1"}); code != 200 {
		t.Fatalf("read-only may look at a certificate: %d", code)
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/pki", atok, map[string]any{"action": "issue", "name": "gw2", "ca": "site-ca", "sans": []string{"192.0.2.1"}}); code != 200 {
		t.Fatalf("issue: %d", code)
	}
	if last := asked[len(asked)-1]; last.Sub != control.PKIIssue || last.Role != "admin" || last.CA != "site-ca" || last.SANs[0] != "192.0.2.1" {
		t.Fatalf("%+v", last)
	}
	// Delete (D262): for those who may configure, with the kind handed on.
	if code, _ = e.call(webUID, "POST", "/api/v1/pki", rtok, map[string]any{"action": "delete", "kind": "cert", "name": "gw1"}); code != http.StatusForbidden {
		t.Fatalf("read-only deleted a certificate: %d", code)
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/pki", atok, map[string]any{"action": "delete", "kind": "trusted", "name": "partner-ca"}); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if last := asked[len(asked)-1]; last.Sub != control.PKIDelete || last.Which != control.PKIKindTrusted || last.Name != "partner-ca" {
		t.Fatalf("%+v", last)
	}
	// What is not a certificate never reaches root's process.
	n := len(asked)
	for _, action := range []string{"import-cert", "import-peer", "import-trust", "import-crl"} {
		if code, _ = e.call(webUID, "POST", "/api/v1/pki", atok, map[string]any{"action": action, "name": "x", "pem": "this is not PEM", "key_pem": "nor this"}); code != http.StatusBadRequest {
			t.Errorf("%s with rubbish: %d", action, code)
		}
	}
	if code, _ = e.call(webUID, "POST", "/api/v1/pki", atok, map[string]any{"action": "import-trust", "name": "x", "pem": strings.Repeat("A", maxPEM+1)}); code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized: %d", code)
	}
	if len(asked) != n {
		t.Fatalf("rubbish was passed on to vgwd: %+v", asked[n:])
	}
	// The key's type, where a CA or a certificate is made (D345); one
	// that is not offered, or given to another action, is refused here.
	if code, _ = e.call(webUID, "POST", "/api/v1/pki", atok, map[string]any{"action": "ca-create", "name": "pq-ca", "key_type": "mldsa87"}); code != 200 {
		t.Fatalf("ca-create: %d", code)
	}
	if last := asked[len(asked)-1]; last.Sub != control.PKICACreate || last.KeyType != "mldsa87" {
		t.Fatalf("%+v", last)
	}
	// ML-DSA-65 as well (the user, 2026-12-08).
	for _, kt := range []string{"mldsa65"} {
		if code, _ = e.call(webUID, "POST", "/api/v1/pki", atok, map[string]any{"action": "issue", "name": "gw-" + kt, "ca": "pq-ca", "key_type": kt}); code != 200 {
			t.Fatalf("issue %s: %d", kt, code)
		}
		if last := asked[len(asked)-1]; last.Sub != control.PKIIssue || last.KeyType != kt {
			t.Fatalf("%+v", last)
		}
	}
	n = len(asked)
	for _, body := range []map[string]any{
		{"action": "ca-create", "name": "x", "key_type": "mldsa99"},
		// ML-DSA-44 is not made (D346).
		{"action": "ca-create", "name": "x", "key_type": "mldsa44"},
		{"action": "issue", "name": "x", "ca": "pq-ca", "key_type": "mldsa44"},
		{"action": "issue", "name": "x", "ca": "pq-ca", "key_type": "rsa2048"},
		{"action": "revoke", "name": "01", "ca": "pq-ca", "key_type": "mldsa87"},
	} {
		if code, _ = e.call(webUID, "POST", "/api/v1/pki", atok, body); code != http.StatusBadRequest {
			t.Errorf("%v: %d", body, code)
		}
	}
	if len(asked) != n {
		t.Fatalf("a key type not offered was passed on: %+v", asked[n:])
	}
}

func TestAdminNetworksFilterAndConfirm(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpFilter {
			*asked = append(*asked, r)
			return &control.Response{OK: true, Filter: []filterrender.Chain{{Name: "management", Title: "Management interface",
				Rules: []filterrender.Rule{{Text: "drop", What: "Everything else", Counted: true, Packets: 5, Bytes: 300}}}}}, nil
		}
		return inner(r)
	}
	e.create("alice", accounts.RoleAdmin)
	e.create("ro", accounts.RoleReadOnly)
	tok, _ := e.loginFully("alice")
	ro, _ := e.loginFully("ro")

	// The admin networks go into the candidate, blanks dropped.
	code, out := e.call(webUID, "PUT", "/api/v1/management", tok, map[string]any{"admin_networks": []string{" 172.30.0.0/16 ", "", "2001:db8::/32"}})
	last := (*asked)[len(*asked)-1]
	if code != 200 || out["saved"] != true || last.Op != control.OpLoad ||
		!strings.Contains(last.Text, "admin_networks:\n    - 172.30.0.0/16\n    - 2001:db8::/32") || !strings.Contains(last.Text, "the-real-secret-key") {
		t.Fatalf("%d %v\n%s", code, out, last.Text)
	}
	if code, _ := e.call(webUID, "PUT", "/api/v1/management", ro, map[string]any{"admin_networks": []string{}}); code != http.StatusForbidden {
		t.Fatalf("a read-only account changed the admin networks: %d", code)
	}
	// The filter with its counters is readable by a read-only account.
	code, out = e.call(webUID, "GET", "/api/v1/filter", ro, nil)
	chains, _ := out["chains"].([]any)
	nets, _ := out["admin_networks"].([]any)
	if code != 200 || len(chains) != 1 || len(nets) != 2 {
		t.Fatalf("%d %v", code, out)
	}
	// A confirmation must say when its connection began, and that goes to vgwd.
	if code, _ := e.call(webUID, "POST", "/api/v1/config/confirm", tok, map[string]any{}); code != http.StatusBadRequest {
		t.Fatalf("a confirmation without a connection time: %d", code)
	}
	code, out = e.call(webUID, "POST", "/api/v1/config/confirm", tok, map[string]any{"conn_since": 12345})
	// The last request but whether to account for it (D299).
	for _, r := range *asked {
		if r.Op == control.OpConfirm {
			last = r
		}
	}
	if code != 200 || out["ok"] != true || last.Op != control.OpConfirm || last.Since != 12345 {
		t.Fatalf("%d %v %+v", code, out, last)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/config/confirm", ro, map[string]any{"conn_since": 12345}); code != http.StatusForbidden {
		t.Fatalf("a read-only account confirmed: %d", code)
	}
}

func TestBGPThroughTheAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	nb := map[string]any{"address": "169.254.1.2", "remote_as": 64512, "enabled": true, "bfd": true, "password": "md5-secret"}
	vr := map[string]any{"name": "VR-01", "static_routes": []any{}, "nat": []any{},
		"bgp": map[string]any{"asn": 65001, "networks": []string{"10.1.0.0/24"}, "redistribute": []string{}, "neighbors": []any{nb}}}
	code, out := e.call(webUID, "PUT", "/api/v1/virtual-routers/VR-01", tok, vr)
	last := (*asked)[len(*asked)-1]
	if code != 200 || out["saved"] != true || last.Op != control.OpLoad || !strings.Contains(last.Text, "password: md5-secret") || !strings.Contains(last.Text, "asn: 65001") {
		t.Fatalf("%d %v\n%s", code, out, last.Text)
	}
	// Read back: the password is a placeholder, never the password.
	code, out = e.call(webUID, "GET", "/api/v1/network", tok, nil)
	b, _ := json.Marshal(out)
	if code != 200 || strings.Contains(string(b), "md5-secret") || !strings.Contains(string(b), `"password":"********"`) {
		t.Fatalf("%d %s", code, b)
	}
	code, out = e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
	if text, _ := out["text"].(string); code != 200 || strings.Contains(text, "md5-secret") {
		t.Fatalf("the configuration text shows the password:\n%s", text)
	}
	// Sent back with the placeholder: the password is kept. A disabled neighbor is stored as such.
	nb["password"], nb["enabled"] = "********", false
	code, out = e.call(webUID, "PUT", "/api/v1/virtual-routers/VR-01", tok, vr)
	last = (*asked)[len(*asked)-1]
	if code != 200 || out["saved"] != true || !strings.Contains(last.Text, "password: md5-secret") || !strings.Contains(last.Text, "enabled: false") {
		t.Fatalf("%d %v\n%s", code, out, last.Text)
	}
	// A placeholder for a neighbor that never had a password is refused.
	nb["address"] = "169.254.1.6"
	n := len(*asked)
	code, out = e.call(webUID, "PUT", "/api/v1/virtual-routers/VR-01", tok, vr)
	if code != 200 || out["saved"] != false {
		t.Fatalf("%d %v", code, out)
	}
	for _, r := range (*asked)[n:] {
		if r.Op == control.OpLoad {
			t.Fatal("a configuration with an unknown password was stored")
		}
	}
}

func TestRoutingPolicyThroughTheAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	sent := func() string { return (*asked)[len(*asked)-1].Text }
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	code, out := e.call(webUID, "PUT", "/api/v1/prefix-lists/BRANCH", tok, map[string]any{"name": "BRANCH", "entries": []any{
		map[string]any{"action": "permit", "prefix": "10.2.0.0/16", "le": 24}, map[string]any{"action": "deny", "prefix": "10.3.3.0/24"}}})
	if code != 200 || out["saved"] != true || !strings.Contains(sent(), "prefix_lists:") || !strings.Contains(sent(), "le: 24") || strings.Contains(sent(), "action: permit") || !strings.Contains(sent(), "action: deny") {
		t.Fatalf("%d %v\n%s", code, out, sent())
	}
	if code, _ := e.call(webUID, "PUT", "/api/v1/prefix-lists/OTHER", tok, map[string]any{"name": "BRANCH"}); code != 400 {
		t.Errorf("a name that differs from the address: %d", code)
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/route-maps/NONE", tok, nil); code != 404 {
		t.Errorf("deleting a route map that is not there: %d", code)
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/prefix-lists/NONE", tok, nil); code != 404 {
		t.Errorf("deleting a prefix list that is not there: %d", code)
	}
	code, out = e.call(webUID, "PUT", "/api/v1/route-maps/FROM-PEER", tok, map[string]any{"name": "FROM-PEER", "rules": []any{
		map[string]any{"action": "permit", "match_prefix_list": "BRANCH", "set_local_preference": 200, "set_metric": 0, "set_as_path_prepend": []int{65001}},
		map[string]any{"action": "deny"}}})
	if code != 200 || out["saved"] != true || !strings.Contains(sent(), "route_maps:") || !strings.Contains(sent(), "set_metric: 0") || !strings.Contains(sent(), "match_prefix_list: BRANCH") {
		t.Fatalf("%d %v\n%s", code, out, sent())
	}
	// A reader may not change the policy.
	e.create("bob", accounts.RoleReadOnly)
	rtok, _ := e.loginFully("bob")
	if code, _ := e.call(webUID, "DELETE", "/api/v1/prefix-lists/BRANCH", rtok, nil); code != 403 {
		t.Errorf("a read-only account deleted a prefix list: %d", code)
	}
}

func TestRoutingTableThroughTheAPI(t *testing.T) {
	e := setup(t)
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpRoutes:
			return &control.Response{OK: true, RoutesMore: 3, Routes: []control.Route{
				{Instance: "VR-01", Destination: "10.203.10.0/24", Origin: "bgp", Used: true, NextHops: []control.Hop{{Gateway: "169.254.1.2", Interface: "TUN-0001"}}},
				{Instance: "VR-01", Destination: "10.9.0.0/16", Origin: "static"}}}, nil
		case control.OpStatus:
			return &control.Response{OK: true, BFD: []control.BFDPeer{{VirtualRouter: "VR-01", Peer: "169.254.1.2", State: "up"}}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.create("olga", accounts.RoleOperator)
	tok, _ := e.loginFully("olga")
	code, out := e.call(webUID, "GET", "/api/v1/routes", tok, nil)
	routes, _ := out["routes"].([]any)
	if code != 200 || len(routes) != 2 || out["more"] != float64(3) {
		t.Fatalf("%d %v", code, out)
	}
	if r := routes[0].(map[string]any); r["origin"] != "bgp" || r["used"] != true || r["next_hops"].([]any)[0].(map[string]any)["interface"] != "TUN-0001" {
		t.Errorf("%v", r)
	}
	// A route without a next hop still has the list, empty.
	if hops, ok := routes[1].(map[string]any)["next_hops"].([]any); !ok || len(hops) != 0 {
		t.Errorf("%v", routes[1])
	}
	code, out = e.call(webUID, "GET", "/api/v1/status", tok, nil)
	if bfd, _ := out["bfd"].([]any); code != 200 || len(bfd) != 1 || bfd[0].(map[string]any)["peer"] != "169.254.1.2" {
		t.Errorf("status: %d %v", code, out)
	}
	e.create("ann", accounts.RoleAuditor)
	atok, _ := e.loginFully("ann")
	if code, _ := e.call(webUID, "GET", "/api/v1/routes", atok, nil); code != 403 {
		t.Errorf("an auditor read the routing tables: %d", code)
	}
}

func TestCryptoProfilesThroughTheAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	sent := func() string { return (*asked)[len(*asked)-1].Text }
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	code, out := e.call(webUID, "GET", "/api/v1/profiles", tok, nil)
	ike, _ := out["ike"].([]any)
	if code != 200 || len(ike) < 2 || len(out["algorithms"].(map[string]any)["dh"].([]any)) < 5 {
		t.Fatalf("%d %v", code, out)
	}
	first := ike[0].(map[string]any)
	if first["builtin"] != true || first["lifetime"] != "8h" || first["dpd_interval"] != "10s" {
		t.Errorf("the first built-in profile: %v", first)
	}
	p := map[string]any{"name": "p1-own", "version": 2, "encryption": []string{"aes256"}, "integrity": []string{"sha256"}, "dh": []string{"ecp384", "ecp256"},
		"lifetime": "4h", "fragmentation": true, "dpd": true, "dpd_interval": "15s", "dpd_action": "restart", "comment": "mine"}
	code, out = e.call(webUID, "PUT", "/api/v1/ike-profiles/p1-own", tok, p)
	if code != 200 || out["saved"] != true || !strings.Contains(sent(), "ike_profiles:") || !strings.Contains(sent(), "name: p1-own") || !strings.Contains(sent(), "lifetime: 4h") ||
		!strings.Contains(sent(), "- ecp384\n") || !strings.Contains(sent(), "interval: 15s") {
		t.Fatalf("%d %v\n%s", code, out, sent())
	}
	// Its own profiles come before the built-in ones, and are not built in.
	_, out = e.call(webUID, "GET", "/api/v1/profiles", tok, nil)
	if own := out["ike"].([]any)[0].(map[string]any); own["name"] != "p1-own" || own["builtin"] != false || own["comment"] != "mine" {
		t.Errorf("%v", own)
	}
	// A time that cannot be read is not saved.
	before := len(*asked)
	p["lifetime"] = "soon"
	code, out = e.call(webUID, "PUT", "/api/v1/ike-profiles/p1-own", tok, p)
	if code != 200 || out["saved"] != false || len(*asked) != before+1 {
		t.Errorf("a bad time: %d %v", code, out)
	}
	code, out = e.call(webUID, "PUT", "/api/v1/ipsec-profiles/p2-own", tok, map[string]any{"name": "p2-own", "encryption": []string{"aes256gcm16"}, "pfs_dh": "ecp384",
		"additional_ke": []string{"mlkem1024"}, "pq_required": true, "lifetime": "30m", "anti_replay": true, "replay_window": 256})
	if code != 200 || out["saved"] != true || !strings.Contains(sent(), "ipsec_profiles:") || !strings.Contains(sent(), "protocol: esp") || !strings.Contains(sent(), "window: 256") ||
		!strings.Contains(sent(), "additional_ke:\n") || !strings.Contains(sent(), "- mlkem1024\n") || !strings.Contains(sent(), "pq_required: true") {
		t.Fatalf("%d %v\n%s", code, out, sent())
	}
	// The built-ins of D333: CNSA 2.0's IPSec profile has ML-KEM-1024,
	// required, and no IKE profile has IKEv1's DPD timeout.
	_, out = e.call(webUID, "GET", "/api/v1/profiles", tok, nil)
	for _, x := range out["ipsec"].([]any) {
		if p := x.(map[string]any); p["name"] == "p2-NSA-CNSA2-GCM-256" && (fmt.Sprint(p["additional_ke"]) != "[mlkem1024]" || p["pq_required"] != true) {
			t.Errorf("%v", p)
		}
	}
	for _, x := range out["ike"].([]any) {
		if p := x.(map[string]any); p["builtin"] == true && p["dpd_timeout"] != "0s" {
			t.Errorf("%v", p)
		}
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/ipsec-profiles/p2-own", tok, nil); code != 200 || strings.Contains(sent(), "p2-own") {
		t.Errorf("delete: %d\n%s", code, sent())
	}
	// A built-in's name is refused before anything is stored: a name a
	// built-in took later would be renamed when the candidate is read
	// (D339), and the commit would not refuse it.
	before = len(*asked)
	for path, name := range map[string]string{"/api/v1/ike-profiles/": "p1-Roswell-Default", "/api/v1/ipsec-profiles/": "p2-NSA-CNSA1-GCM-256"} {
		code, out = e.call(webUID, "PUT", path+name, tok, map[string]any{"name": name, "lifetime": "1h"})
		if code != 200 || out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), "this is the name of a built-in profile") || len(*asked) != before {
			t.Errorf("a built-in's name: %d %v", code, out)
		}
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/ike-profiles/p1-Roswell-Default", tok, nil); code != 404 {
		t.Errorf("a built-in profile was deleted: %d", code)
	}
}

func TestAddressesAndTagsThroughTheAPI(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	sent := func() string { return (*asked)[len(*asked)-1].Text }
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	if code, out := e.call(webUID, "PUT", "/api/v1/tags/prod", tok, map[string]any{"name": "prod", "color": "red"}); code != 200 || out["saved"] != true || !strings.Contains(sent(), "tags:") {
		t.Fatalf("%d %v", code, out)
	}
	code, out := e.call(webUID, "PUT", "/api/v1/addresses/branch-lan", tok, map[string]any{"name": "branch-lan", "value": "10.2.0.0/16", "comment": "branch", "tags": []string{"prod"}})
	if code != 200 || out["saved"] != true || !strings.Contains(sent(), "addresses:") || !strings.Contains(sent(), "value: 10.2.0.0/16") {
		t.Fatalf("%d %v\n%s", code, out, sent())
	}
	code, out = e.call(webUID, "GET", "/api/v1/objects", tok, nil)
	addrs, _ := out["addresses"].([]any)
	tags, _ := out["tags"].([]any)
	if code != 200 || len(addrs) != 1 || len(tags) != 1 || len(out["colors"].([]any)) != 8 {
		t.Fatalf("%d %v", code, out)
	}
	if a := addrs[0].(map[string]any); a["kind"] != "network" || a["tags"].([]any)[0] != "prod" || len(a["used_by"].([]any)) != 0 {
		t.Errorf("%v", a)
	}
	if tg := tags[0].(map[string]any); tg["used_by"].([]any)[0] != "Address branch-lan" {
		t.Errorf("%v", tg)
	}
	// The VPN form is told the objects too.
	if _, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil); len(out["addresses"].([]any)) != 1 || len(out["tags"].([]any)) != 1 {
		t.Errorf("the VPN answer lacks the objects: %v", out)
	}
	// Deleting a tag takes it off what carries it.
	if code, _ := e.call(webUID, "DELETE", "/api/v1/tags/prod", tok, nil); code != 200 || strings.Contains(sent(), "prod") || !strings.Contains(sent(), "branch-lan") {
		t.Errorf("delete tag: %d\n%s", code, sent())
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/addresses/branch-lan", tok, nil); code != 200 || strings.Contains(sent(), "branch-lan") {
		t.Errorf("delete address: %d\n%s", code, sent())
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/addresses/branch-lan", tok, nil); code != 404 {
		t.Errorf("deleting what is gone: %d", code)
	}
}

func TestBGPNeighborRoutesThroughTheAPI(t *testing.T) {
	e := setup(t)
	var got control.Request
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op != control.OpBGPRoutes {
			return &control.Response{OK: true}, nil
		}
		got = r
		if r.Neighbor != "169.254.1.2" {
			return &control.Response{Error: r.Neighbor + " is not a BGP neighbor of " + r.Name}, nil
		}
		return &control.Response{OK: true, BGPRoutes: &control.BGPRoutes{VirtualRouter: r.Name, Neighbor: r.Neighbor, RefusedKnown: true,
			Received: []control.BGPRoute{{Prefix: "10.203.10.0/24", NextHop: "169.254.1.2", ASPath: "65003", LocalPref: -1, Metric: 0, Accepted: true, Best: true}}}}, nil
	}
	e.create("olga", accounts.RoleOperator)
	tok, _ := e.loginFully("olga")
	code, out := e.call(webUID, "GET", "/api/v1/bgp-routes?vr=VR-01&neighbor=169.254.1.2", tok, nil)
	if code != 200 || got.Name != "VR-01" || len(out["received"].([]any)) != 1 || len(out["sent"].([]any)) != 0 || out["refused_known"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if code, out := e.call(webUID, "GET", "/api/v1/bgp-routes?vr=VR-01&neighbor=10.9.9.9", tok, nil); code != 404 || !strings.Contains(fmt.Sprint(out["message"]), "is not a BGP neighbor") {
		t.Errorf("an unknown neighbor: %d %v", code, out)
	}
	e.create("ann", accounts.RoleAuditor)
	atok, _ := e.loginFully("ann")
	if code, _ := e.call(webUID, "GET", "/api/v1/bgp-routes?vr=VR-01&neighbor=169.254.1.2", atok, nil); code != 403 {
		t.Errorf("an auditor read a neighbor's routes: %d", code)
	}
}

func TestClusterThroughTheAPI(t *testing.T) {
	e := setup(t)
	var got []control.Request
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op != control.OpCluster {
			return &control.Response{OK: true}, nil
		}
		got = append(got, r)
		if r.Sub == "status" {
			return &control.Response{OK: true, Text: `{"mode":"disabled","me":{"uuid":"u","name":"gw1","addresses":["10.0.0.1"]}}`}, nil
		}
		if strings.Contains(r.Text, "short") {
			return &control.Response{Error: "the one-time password must have 8 to 32 characters; this one has 5"}, nil
		}
		return &control.Response{OK: true, Text: `{"mode":"establish"}`}, nil
	}
	e.create("root1", accounts.RoleSuperuser)
	stok, _ := e.loginFully("root1")
	e.create("alice", accounts.RoleAdmin)
	atok, _ := e.loginFully("alice")
	// Anyone who may read sees the state.
	if code, out := e.call(webUID, "GET", "/api/v1/cluster", atok, nil); code != 200 || out["mode"] != "disabled" || out["me"].(map[string]any)["name"] != "gw1" {
		t.Fatalf("%d %v", code, out)
	}
	// Only a superuser forms or leaves a cluster; an admin, who may commit, may not.
	before := len(got)
	if code, _ := e.call(webUID, "POST", "/api/v1/cluster", atok, map[string]string{"action": "establish", "password": "correct horse battery"}); code != 403 || len(got) != before {
		t.Errorf("an admin formed a cluster: %d", code)
	}
	code, out := e.call(webUID, "POST", "/api/v1/cluster", stok, map[string]string{"action": "join", "password": "correct horse battery", "address": "10.0.0.2", "fingerprint": "AB12-CD34-EF56-7890-ABCD"})
	last := got[len(got)-1]
	if code != 200 || out["ok"] != true || last.Sub != "join" || !strings.Contains(last.Text, `"address":"10.0.0.2"`) || !strings.Contains(last.Text, `"password":"correct horse battery"`) ||
		!strings.Contains(last.Text, `"fingerprint":"AB12-CD34-EF56-7890-ABCD"`) {
		t.Errorf("join: %d %v %+v", code, out, last)
	}
	// What vgwd refuses comes back in its words.
	if code, out := e.call(webUID, "POST", "/api/v1/cluster", stok, map[string]string{"action": "establish", "password": "short"}); code != 409 || !strings.Contains(fmt.Sprint(out["message"]), "8 to 32 characters") {
		t.Errorf("a short password: %d %v", code, out)
	}
	before = len(got)
	if code, _ := e.call(webUID, "POST", "/api/v1/cluster", stok, map[string]string{"action": "reboot"}); code != 400 || len(got) != before {
		t.Errorf("an action that does not exist: %d", code)
	}
}

func TestNATRulesBelongToTheVPNConnection(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	sent := func() string { return (*asked)[len(*asked)-1].Text }
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	_, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
	conn := out["connections"].([]any)[0].(map[string]any)
	if nat, ok := conn["nat"].([]any); !ok || len(nat) != 0 {
		t.Fatalf("a VPN Connection without rules: %v", conn["nat"])
	}
	name := conn["name"].(string)
	conn["nat"] = []any{map[string]any{"name": "ours", "type": "static", "side": "local", "real": "10.1.0.0/24", "seen_as": "172.16.1.0/24"},
		map[string]any{"name": "theirs", "type": "static", "side": "peer", "real": "10.9.0.0/24", "seen_as": "172.16.9.0/24"}}
	code, res := e.call(webUID, "PUT", "/api/v1/vpn/"+name, tok, conn)
	if code != 200 || res["saved"] != true {
		t.Fatalf("%d %v", code, res)
	}
	// Written under the VPN Connection, without an interface; "local" is the default and is not written.
	text := sent()
	vpnPart := text[strings.Index(text, "vpn_connections:"):]
	if !strings.Contains(vpnPart, "nat:") || !strings.Contains(vpnPart, "name: ours") || !strings.Contains(vpnPart, "side: peer") || strings.Contains(vpnPart, "side: local") ||
		strings.Contains(text[:strings.Index(text, "vpn_connections:")], "nat:") {
		t.Errorf("written:\n%s", text)
	}
	// The Virtual Router lists them, read only, with their VPN Connection and interface.
	_, out = e.call(webUID, "GET", "/api/v1/network", tok, nil)
	vr := out["virtual_routers"].([]any)[0].(map[string]any)
	tn, _ := vr["tunnel_nat"].([]any)
	if len(tn) != 2 || tn[0].(map[string]any)["vpn"] != name || tn[0].(map[string]any)["interface"] == "" || len(vr["nat"].([]any)) != 0 {
		t.Errorf("the Virtual Router's view: %v / %v", vr["tunnel_nat"], vr["nat"])
	}
	// Saving the Virtual Router does not touch the rules.
	if code, _ := e.call(webUID, "PUT", "/api/v1/virtual-routers/"+vr["name"].(string), tok, vr); code != 200 || !strings.Contains(sent(), "name: theirs") {
		t.Errorf("a Virtual Router save lost the NAT rules:\n%s", sent())
	}
}

func TestTheAPIWorksOnThisGatewaysViewOfASharedFile(t *testing.T) {
	const shared = `
schema_version: 2
interfaces:
  - {label: OUT-0001}
virtual_routers: [{name: VR-01}]
gateways:
  - uuid: cf61d42d-5d44-4c47-9bd8-63845817669d
    name: gw1
    interfaces: [{label: OUT-0001, addresses: [192.0.2.1/24]}]
    virtual_routers:
      - name: VR-01
        bgp: {asn: 65001, neighbors: [{address: 192.0.2.9, remote_as: 65003, multihop: 2, password: gw1-secret}]}
  - uuid: 6a3f3c69-7b58-4281-91e5-21804272c91e
    name: gw2
    interfaces: [{label: OUT-0001, addresses: [192.0.2.2/24]}]
    virtual_routers:
      - name: VR-01
        bgp: {asn: 65001, neighbors: [{address: 192.0.2.9, remote_as: 65003, multihop: 2, password: gw2-secret}]}
`
	e := setup(t)
	text := shared
	var loads []string
	var members []control.Member // none: a gateway by itself
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpShow:
			// vgwd says whose view the text is to be read as.
			return &control.Response{OK: true, Text: text, Gateway: "cf61d42d-5d44-4c47-9bd8-63845817669d", GatewayName: "gw1", Members: members}, nil
		case control.OpOverview:
			return &control.Response{OK: true, Overview: &control.Overview{Hostname: "gw1", Members: members}}, nil
		case control.OpLoad:
			text = r.Text
			loads = append(loads, r.Text)
			return &control.Response{OK: true, Pending: true}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	// The pages see this gateway's addresses, not the other's.
	_, out := e.call(webUID, "GET", "/api/v1/network", tok, nil)
	if in := out["interfaces"].([]any)[0].(map[string]any); in["addresses"].([]any)[0] != "192.0.2.1/24" {
		t.Fatalf("%v", in)
	}
	// A change through the API changes this gateway's section and keeps the other's.
	code, res := e.call(webUID, "PUT", "/api/v1/interfaces/OUT-0001", tok, map[string]any{"label": "OUT-0001", "addresses": []string{"192.0.2.1/24", "192.0.2.5/24"}, "gateways": []string{}})
	if code != 200 || res["saved"] != true || len(loads) != 1 {
		t.Fatalf("%d %v", code, res)
	}
	sent := loads[0]
	if !strings.Contains(sent, "schema_version: 2") || !strings.Contains(sent, "192.0.2.5/24") || !strings.Contains(sent, "192.0.2.2/24") || !strings.Contains(sent, "gw2-secret") ||
		strings.Count(sent, "uuid:") != 2 {
		t.Errorf("what vgwd was given:\n%s", sent)
	}
	// The Configuration text shows the whole file, with the secrets of
	// both gateways hidden, and saving it back puts both back.
	_, out = e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
	shown, _ := out["text"].(string)
	if strings.Contains(shown, "gw1-secret") || strings.Contains(shown, "gw2-secret") || strings.Count(shown, config.Redacted) != 2 || !strings.Contains(shown, "name: gw2") {
		t.Fatalf("shown:\n%s", shown)
	}
	code, res = e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": strings.Replace(shown, "192.0.2.2/24", "192.0.2.22/24", 1)})
	if code != 200 || res["saved"] != true {
		t.Fatalf("%d %v", code, res)
	}
	if last := loads[len(loads)-1]; !strings.Contains(last, "gw1-secret") || !strings.Contains(last, "gw2-secret") || !strings.Contains(last, "192.0.2.22/24") {
		t.Errorf("saved back:\n%s", last)
	}

	// The Gateway field (SPEC §8.2). By itself a gateway has no other to choose.
	const gw1, gw2 = "cf61d42d-5d44-4c47-9bd8-63845817669d", "6a3f3c69-7b58-4281-91e5-21804272c91e"
	if code, _ := e.call(webUID, "POST", "/api/v1/session/gateway", tok, map[string]string{"uuid": gw2}); code != 404 {
		t.Errorf("choosing a gateway outside a cluster: %d", code)
	}
	members = []control.Member{{UUID: gw1, Name: "gw1", Own: true}, {UUID: gw2, Name: "gw2"}}
	if _, o := e.call(webUID, "GET", "/api/v1/overview", tok, nil); o["editing"] != gw1 || len(o["members"].([]any)) != 2 {
		t.Fatalf("overview in a cluster: %v", o)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/session/gateway", tok, map[string]string{"uuid": "00000000-0000-4000-8000-000000000009"}); code != 404 {
		t.Errorf("choosing a gateway that is no member: %d", code)
	}
	if code, o := e.call(webUID, "POST", "/api/v1/session/gateway", tok, map[string]string{"uuid": gw2}); code != 200 || o["name"] != "gw2" {
		t.Fatalf("choosing the other member: %d %v", code, o)
	}
	if _, o := e.call(webUID, "GET", "/api/v1/overview", tok, nil); o["editing"] != gw2 {
		t.Errorf("overview after the choice: %v", o)
	}
	// The same pages now show and change the other member's own values.
	_, out = e.call(webUID, "GET", "/api/v1/network", tok, nil)
	if in := out["interfaces"].([]any)[0].(map[string]any); in["addresses"].([]any)[0] != "192.0.2.22/24" {
		t.Fatalf("the other member's view: %v", in)
	}
	code, res = e.call(webUID, "PUT", "/api/v1/interfaces/OUT-0001", tok, map[string]any{"label": "OUT-0001", "addresses": []string{"192.0.2.77/24"}, "gateways": []string{}})
	if code != 200 || res["saved"] != true {
		t.Fatalf("%d %v", code, res)
	}
	both, err := config.ParseFor([]byte(loads[len(loads)-1]), gw1, "gw1")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := config.ParseFor([]byte(loads[len(loads)-1]), gw2, "gw2")
	if a, b := both.Interfaces[0].Addresses, other.Interfaces[0].Addresses; len(a) != 2 || a[0] != "192.0.2.1/24" || len(b) != 1 || b[0] != "192.0.2.77/24" {
		t.Errorf("after a change to the other member: gw1 %v, gw2 %v", a, b)
	}
	if other.VirtualRouters[0].BGP.Neighbors[0].Password != "gw2-secret" || both.VirtualRouters[0].BGP.Neighbors[0].Password != "gw1-secret" {
		t.Error("a change to the other member lost a secret")
	}
	// Another session still edits its own gateway; and so does this one
	// once the cluster is gone.
	e.create("bob", accounts.RoleAdmin)
	tok2, _ := e.loginFully("bob")
	_, out = e.call(webUID, "GET", "/api/v1/network", tok2, nil)
	if in := out["interfaces"].([]any)[0].(map[string]any); in["addresses"].([]any)[0] != "192.0.2.1/24" {
		t.Errorf("another session: %v", in)
	}
	members = nil
	_, out = e.call(webUID, "GET", "/api/v1/network", tok, nil)
	if in := out["interfaces"].([]any)[0].(map[string]any); in["addresses"].([]any)[0] != "192.0.2.1/24" {
		t.Errorf("after the cluster is gone: %v", in)
	}
}

func TestTheAccountsFollowTheOtherMember(t *testing.T) {
	a, b := setup(t), setup(t)
	a.create("alice", accounts.RoleSuperuser)
	b.create("bob", accounts.RoleSuperuser)
	theirs, _, err := a.s.Accounts.Export()
	if err != nil {
		t.Fatal(err)
	}
	// Bob is logged in on gateway 2 when gateway 1's accounts arrive.
	b.s.mu.Lock()
	b.s.sessions = map[string]*session{"tok": {name: "bob", role: accounts.RoleSuperuser, created: b.now, seen: b.now}}
	b.s.mu.Unlock()
	var reports []control.AccountsReport
	take := theirs
	b.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op != control.OpAccounts {
			t.Fatalf("asked %q", r.Op)
		}
		var rep control.AccountsReport
		if err := json.Unmarshal([]byte(r.Text), &rep); err != nil {
			t.Fatal(err)
		}
		reports = append(reports, rep)
		reply := control.AccountsReply{Clustered: true}
		if len(reports) == 1 {
			reply.Take, reply.Revision = take, 5
		}
		text, _ := json.Marshal(reply)
		return &control.Response{OK: true, Text: string(text)}, nil
	}
	clustered, err := b.s.AccountsSync()
	if err != nil || !clustered {
		t.Fatalf("%v %v", clustered, err)
	}
	if len(reports) != 2 || reports[0].Count != 1 || reports[1].Took != 5 || reports[1].TookError != "" || string(reports[1].Data) != string(theirs) {
		t.Fatalf("%d reports: %+v", len(reports), reports)
	}
	if _, err := b.s.Accounts.Get("bob"); err == nil {
		t.Error("gateway 2 still has its own account")
	}
	if _, err := b.s.Accounts.CheckPasswordOf("alice", pw, here); err != nil {
		t.Errorf("gateway 1's account does not work on gateway 2: %v", err)
	}
	b.s.mu.Lock()
	left := len(b.s.sessions)
	b.s.mu.Unlock()
	if left != 0 {
		t.Error("the session of an account that is gone goes on")
	}
	// Accounts that are not taken: vgwd is told why, and nothing changes.
	reports, take = nil, []byte(`[{"name":"mallory","role":"admin"}]`)
	if _, err := b.s.AccountsSync(); err != nil {
		t.Fatal(err)
	}
	if len(reports) != 2 || reports[1].Took != 5 || reports[1].TookError == "" || string(reports[1].Data) != string(theirs) {
		t.Fatalf("%+v", reports)
	}
}

func TestTheStatusFollowsTheGatewayChoice(t *testing.T) {
	e := setup(t)
	members := []control.Member{{UUID: "uuid-1", Name: "gw1", Own: true}, {UUID: "uuid-2", Name: "gw2"}}
	var asked []string
	peerFails := ""
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		asked = append(asked, r.Op+"/"+r.Which)
		switch {
		case r.Op == control.OpOverview:
			return &control.Response{OK: true, Overview: &control.Overview{Hostname: "gw1", Members: members}}, nil
		case r.Op == control.OpStatus && r.Which == control.WhichPeer:
			if peerFails != "" {
				return &control.Response{Error: peerFails}, nil
			}
			return &control.Response{OK: true, Member: &control.MemberStatus{Name: "gw2", Age: 3,
				Status: control.Response{OK: true, Text: "gw2's tunnels", Tunnels: []control.Tunnel{{Name: "only-on-gw2", State: "up"}}},
				Ports:  []control.Port{{Device: "enX9"}}}}, nil
		case r.Op == control.OpStatus:
			return &control.Response{OK: true, Text: "gw1's tunnels", Tunnels: []control.Tunnel{{Name: "only-on-gw1", State: "up"}}}, nil
		case r.Op == control.OpPorts:
			return &control.Response{OK: true, Ports: []control.Port{{Device: "enX1"}}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.s.mu.Lock()
	sess := &session{name: "alice", role: accounts.RoleAdmin, created: e.now, seen: e.now}
	e.s.sessions = map[string]*session{"tok": sess}
	e.s.mu.Unlock()
	name := func(out map[string]any) string {
		l, _ := out["tunnels"].([]any)
		if len(l) != 1 {
			return ""
		}
		return l[0].(map[string]any)["name"].(string)
	}
	// This gateway's own status, and nothing about whose it is.
	code, out := e.call(webUID, "GET", "/api/v1/status", "tok", nil)
	if code != 200 || name(out) != "only-on-gw1" || out["remote"] != nil {
		t.Fatalf("%d %v", code, out)
	}
	// The other member chosen: its status, with its name and age, and its
	// ports; this gateway's own status is not asked for.
	e.s.mu.Lock()
	sess.gateway = "uuid-2"
	e.s.mu.Unlock()
	asked = nil
	code, out = e.call(webUID, "GET", "/api/v1/status", "tok", nil)
	if code != 200 || name(out) != "only-on-gw2" || out["remote"] != true || out["gateway"] != "gw2" || out["age"] != float64(3) || out["vpn"] != "gw2's tunnels" {
		t.Fatalf("%d %v", code, out)
	}
	if strings.Join(asked, " ") != "overview/ status/peer" {
		t.Errorf("asked: %v", asked)
	}
	// The other member does not answer: said so, and not shown as this gateway's.
	peerFails = "gw2 has not given its status yet"
	if code, out = e.call(webUID, "GET", "/api/v1/status", "tok", nil); code != 502 || !strings.Contains(fmt.Sprint(out["message"]), "has not given its status") {
		t.Fatalf("%d %v", code, out)
	}
}

func TestManagementSettingsAreSavedInTheCandidate(t *testing.T) {
	e := setup(t)
	text := "schema_version: 2\nvirtual_routers: [{name: VR-01}]\ngateways:\n  - {uuid: cf61d42d-5d44-4c47-9bd8-63845817669d, name: gw1}\n"
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpShow:
			return &control.Response{OK: true, Text: text, Gateway: "cf61d42d-5d44-4c47-9bd8-63845817669d", GatewayName: "gw1"}, nil
		case control.OpLoad:
			text = r.Text
			return &control.Response{OK: true}, nil
		case control.OpOverview:
			return &control.Response{OK: true, Overview: &control.Overview{Hostname: "gw1"}}, nil
		case control.OpSystem:
			return &control.Response{OK: true, System: &control.SystemNow{Hostname: "gw1", Device: "enX0", Addresses: []string{"172.30.10.111/24"}}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.s.mu.Lock()
	e.s.sessions = map[string]*session{"tok": {name: "alice", role: accounts.RoleAdmin, created: e.now, seen: e.now}}
	e.s.mu.Unlock()
	// Nothing set yet: the reply says so and carries what the system has.
	code, out := e.call(webUID, "GET", "/api/v1/system", "tok", nil)
	if code != 200 || out["set"] != false || out["now"].(map[string]any)["device"] != "enX0" {
		t.Fatalf("%d %v", code, out)
	}
	// The two halves are saved one at a time and do not disturb each other.
	if code, out = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names", "hostname": " GW-One ", "dns_servers": []string{"172.31.10.31", " "}}); code != 200 || out["saved"] != true {
		t.Fatalf("%d %v", code, out)
	}
	if code, out = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "interface", "label": "Mgmt", "addresses": []string{"172.30.10.111/24"}, "allow": []string{"https", "ssh", "ping"}}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	// A further management interface with an address, closed to SSH and ping.
	if code, out = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "interface", "label": "Mgmt-02", "addresses": []string{"10.31.0.5/24"}, "allow": []string{"https"}}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if code, out = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "routes", "gateways": []string{"172.30.10.1"},
		"static_routes": []map[string]string{{"destination": "10.99.0.0/16", "gateway": "172.30.10.9", "comment": "monitoring"}, {"destination": " ", "gateway": ""}}}); code != 200 {
		t.Fatalf("%d %v", code, out)
	}
	if !strings.Contains(text, "label: Mgmt-02") || !strings.Contains(text, "Mgmt-02:\n") || strings.Contains(text, "          Mgmt:") || !strings.Contains(text, "- 172.30.10.1\n") {
		t.Errorf("a closed service is recorded for the interface it is closed on only:\n%s", text)
	}
	if code, _ = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "interface", "label": "OUT-0001"}); code != 400 {
		t.Errorf("a data interface was taken for a management interface: %d", code)
	}
	for _, want := range []string{"hostname: gw-one", "172.30.10.111/24", "destination: 10.99.0.0/16", "comment: monitoring", "dns_servers:"} {
		if !strings.Contains(text, want) {
			t.Errorf("the candidate lacks %q:\n%s", want, text)
		}
	}
	code, out = e.call(webUID, "GET", "/api/v1/system", "tok", nil)
	if cfg := out["configured"].(map[string]any); code != 200 || out["set"] != true || cfg["hostname"] != "gw-one" || len(cfg["static_routes"].([]any)) != 1 {
		t.Fatalf("%d %v", code, out)
	}
	// Emptied again, nothing is left in the file.
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "names"})
	// Every service, SNMP with them (D244), is what an interface answers
	// that is not named; without SNMP it is named.
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "interface", "label": "Mgmt", "allow": []string{"https", "ssh", "ping"}})
	if !strings.Contains(text, "- ping") || strings.Contains(text, "- snmp") {
		t.Errorf("an interface closed to SNMP is not named:\n%s", text)
	}
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "interface", "label": "Mgmt", "allow": []string{"https", "ssh", "ping", "snmp"}})
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "interface", "label": "Mgmt-02", "allow": []string{"https", "ssh", "ping", "snmp"}})
	e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "routes"})
	if strings.Contains(text, "management:") {
		t.Errorf("emptied settings are still in the file:\n%s", text)
	}
	if code, _ = e.call(webUID, "PUT", "/api/v1/system", "tok", map[string]any{"part": "other"}); code != 400 {
		t.Errorf("an unknown part: %d", code)
	}
}

// The login page (D222): its notice and pictures are read without a
// session, changed by a superuser only, and a picture is taken by what it
// is, not by what it is called.
func TestLoginPage(t *testing.T) {
	e := setup(t)
	e.s.Dir = t.TempDir()
	// The notice is part of the configuration (D239): a gateway that keeps
	// the text it is given, and has it in force at once.
	held := "schema_version: 1\n"
	pictures := map[string][]byte{}
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpShow:
			return &control.Response{OK: true, Text: held}, nil
		case control.OpLoad:
			held = r.Text
			return &control.Response{OK: true}, nil
		case control.OpLoginNotice:
			c, err := config.Parse([]byte(held))
			if err != nil {
				return &control.Response{Error: err.Error()}, nil
			}
			images := map[string]string{}
			for which, hash := range c.LoginImages {
				if pictures[hash] != nil {
					images[which] = hash
				}
			}
			if c.LoginNotice == nil {
				return &control.Response{OK: true, Unset: true, LoginImages: images}, nil
			}
			return &control.Response{OK: true, Text: *c.LoginNotice, LoginImages: images}, nil
		case control.OpAsset:
			// The daemon keeps a picture under the name of its content (D241).
			if r.Sub == "put" {
				sum := sha256.Sum256(r.Data)
				name := hex.EncodeToString(sum[:])
				pictures[name] = r.Data
				return &control.Response{OK: true, Text: name}, nil
			}
			if pictures[r.Name] == nil {
				return &control.Response{Error: "that picture is not on this gateway"}, nil
			}
			return &control.Response{OK: true, Data: pictures[r.Name]}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.h = e.s.Handler()
	e.create("alice", accounts.RoleSuperuser)
	e.create("bob", accounts.RoleAdmin)
	super, _ := e.loginFully("alice")
	admin, _ := e.loginFully("bob")
	code, out := e.call(webUID, "GET", "/api/v1/login-page", "", nil)
	if code != 200 || out["notice"] != DefaultNotice || out["notice_default"] != true || out["background"] != "" || out["logo"] != "" {
		t.Fatalf("at first: %d %v", code, out)
	}
	if code, _ := e.call(webUID, "PUT", "/api/v1/login-page/notice", admin, map[string]any{"notice": "mine"}); code != http.StatusForbidden {
		t.Errorf("an admin who is no superuser set the notice: %d", code)
	}
	if code, _ := e.call(webUID, "PUT", "/api/v1/login-page/notice", "", map[string]any{"notice": "mine"}); code != http.StatusUnauthorized {
		t.Errorf("the notice was set without a session: %d", code)
	}
	if code, _ := e.call(webUID, "PUT", "/api/v1/login-page/notice", super, map[string]any{"notice": " Authorised staff only.\r\nSecond line. "}); code != 200 {
		t.Fatalf("set the notice: %d", code)
	}
	if _, out = e.call(webUID, "GET", "/api/v1/login-page", "", nil); out["notice"] != "Authorised staff only.\nSecond line." || out["notice_default"] != false {
		t.Errorf("the notice now: %v", out)
	}
	// It went into the configuration, and the page that edits it reads it there.
	if !strings.Contains(held, "login_notice:") {
		t.Errorf("the notice is not in the configuration:\n%s", held)
	}
	if _, out = e.call(webUID, "GET", "/api/v1/login-page/notice", admin, nil); out["notice"] != "Authorised staff only.\nSecond line." || out["notice_default"] != false {
		t.Errorf("the notice of the candidate: %v", out)
	}
	if code, _ := e.call(webUID, "GET", "/api/v1/login-page/notice", "", nil); code != http.StatusUnauthorized {
		t.Errorf("the candidate's notice was read without a session: %d", code)
	}
	// An empty notice is one: the login page then shows none.
	if code, _ := e.call(webUID, "PUT", "/api/v1/login-page/notice", super, map[string]any{"notice": "  "}); code != 200 {
		t.Errorf("an empty notice: %d", code)
	}
	if _, out = e.call(webUID, "GET", "/api/v1/login-page", "", nil); out["notice"] != "" || out["notice_default"] != false {
		t.Errorf("an empty notice now: %v", out)
	}
	if code, _ := e.call(webUID, "PUT", "/api/v1/login-page/notice", super, map[string]any{"notice": strings.Repeat("x", 2001)}); code != http.StatusBadRequest {
		t.Errorf("a notice of 2001 characters: %d", code)
	}
	if code, _ := e.call(webUID, "PUT", "/api/v1/login-page/notice", super, map[string]any{"default": true}); code != 200 {
		t.Errorf("back to the default: %d", code)
	}
	if _, out = e.call(webUID, "GET", "/api/v1/login-page", "", nil); out["notice"] != DefaultNotice {
		t.Errorf("the default did not come back: %v", out)
	}
	// A smallest PNG; a drawing in SVG and plain text are refused whatever
	// they are called.
	png, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
	send := func(tok, which string, data []byte) (int, map[string]any) {
		return e.call(webUID, "PUT", "/api/v1/login-page/image/"+which, tok, map[string]string{"data": base64.StdEncoding.EncodeToString(data)})
	}
	if code, _ := send(admin, "logo", png); code != http.StatusForbidden {
		t.Errorf("an admin who is no superuser sent a picture: %d", code)
	}
	for name, bad := range map[string][]byte{"SVG": []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), "text": []byte("hello"), "nothing": nil, "too large": append(append([]byte{}, png...), make([]byte, maxLogo)...)} {
		if code, _ := send(super, "logo", bad); code != http.StatusBadRequest {
			t.Errorf("%s as a logo: %d", name, code)
		}
	}
	if code, _ := send(super, "favicon", png); code != http.StatusNotFound {
		t.Errorf("a picture that is neither: %d", code)
	}
	// A picture is kept by the daemon under the name of its content, and
	// the configuration names it (D241).
	if code, out = send(super, "logo", png); code != 200 || out["saved"] != true {
		t.Fatalf("a PNG as the logo: %d %v", code, out)
	}
	sum := sha256.Sum256(png)
	m := hex.EncodeToString(sum[:])
	if !strings.Contains(held, "logo: "+m) || len(pictures) != 1 {
		t.Errorf("the logo is not named in the configuration:\n%s", held)
	}
	if _, out = e.call(webUID, "GET", "/api/v1/login-page/notice", admin, nil); out["logo"] != m || out["background"] != "" {
		t.Errorf("the pictures of the candidate: %v", out)
	}
	if _, out = e.call(webUID, "GET", "/api/v1/login-page", "", nil); out["logo"] != m || out["background"] != "" {
		t.Errorf("after the logo: %v", out)
	}
	if code, out = e.call(webUID, "GET", "/api/v1/login-page/image/logo", "", nil); code != 200 || out["type"] != "image/png" || out["data"] != base64.StdEncoding.EncodeToString(png) {
		t.Errorf("the logo read back: %d %v", code, out["type"])
	}
	if code, _ = e.call(webUID, "GET", "/api/v1/login-page/image/background", "", nil); code != http.StatusNotFound {
		t.Errorf("a background that is the default: %d", code)
	}
	if code, _ = e.call(webUID, "DELETE", "/api/v1/login-page/image/logo", super, nil); code != 200 {
		t.Errorf("back to the default logo: %d", code)
	}
	if _, out = e.call(webUID, "GET", "/api/v1/login-page", "", nil); out["logo"] != "" || strings.Contains(held, "login_images") {
		t.Errorf("after going back: %v\n%s", out, held)
	}
	// A picture the configuration names and this gateway does not have yet
	// (it comes from the other member): the product's own is shown.
	held += "login_images:\n  background: " + strings.Repeat("ab", 32) + "\n"
	if _, out = e.call(webUID, "GET", "/api/v1/login-page", "", nil); out["background"] != "" {
		t.Errorf("a picture that is not here is said to be: %v", out)
	}
	if code, _ = e.call(webUID, "GET", "/api/v1/login-page/image/background", "", nil); code != http.StatusNotFound {
		t.Errorf("a picture that is not here was served: %d", code)
	}
}

// The gateway bundle through the API (D236): a superuser only, and only
// with the password of the account typed again.
func TestGatewayBundleThroughTheAPI(t *testing.T) {
	e := setup(t)
	var got []control.Request
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op != control.OpBundle {
			return &control.Response{OK: true}, nil
		}
		got = append(got, r)
		switch r.Sub {
		case "export-data":
			return &control.Response{OK: true, Data: []byte("sealed bytes"), Text: "gw1", Report: []string{"Gateway bundle of gw1."}}, nil
		case "import-data":
			return &control.Response{Error: "this gateway is a member of a cluster"}, nil
		}
		return &control.Response{OK: true, Report: []string{"It is a bundle of this gateway."}}, nil
	}
	e.create("sue", accounts.RoleSuperuser)
	tok, _ := e.loginFully("sue")
	code, out := e.call(webUID, "POST", "/api/v1/bundle/export", tok, map[string]any{"password": pw, "passphrase": "a long passphrase"})
	if code != 200 || out["data"] != "c2VhbGVkIGJ5dGVz" || out["hostname"] != "gw1" || len(got) != 1 || got[0].Sub != "export-data" || got[0].Text != "a long passphrase" {
		t.Fatalf("export: %d %v %+v", code, out, got)
	}
	if code, out = e.call(webUID, "POST", "/api/v1/bundle/show", tok, map[string]any{"password": pw, "passphrase": "p", "data": []byte("sealed bytes")}); code != 200 || string(got[1].Data) != "sealed bytes" || got[1].Sub != "show-data" {
		t.Errorf("show: %d %v", code, out)
	}
	if code, out = e.call(webUID, "POST", "/api/v1/bundle/import", tok, map[string]any{"password": pw, "passphrase": "p", "data": []byte("x")}); code != 409 || out["message"] != "this gateway is a member of a cluster" {
		t.Errorf("a refused import: %d %v", code, out)
	}
	// Without the password of the account, a wrong one, no bundle, or
	// something else to do: nothing reaches the gateway.
	n := len(got)
	for name, c := range map[string]struct {
		what string
		body map[string]any
		code int
	}{
		"no password":    {"export", map[string]any{"passphrase": "a long passphrase"}, 403},
		"wrong password": {"export", map[string]any{"password": "not it", "passphrase": "a long passphrase"}, 403},
		"no bundle":      {"import", map[string]any{"password": pw, "passphrase": "p"}, 400},
		"another verb":   {"erase", map[string]any{"password": pw}, 404},
	} {
		if code, out := e.call(webUID, "POST", "/api/v1/bundle/"+c.what, tok, c.body); code != c.code {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	// An admin is not enough.
	e.create("adam", accounts.RoleAdmin)
	atok, _ := e.loginFully("adam")
	if code, _ := e.call(webUID, "POST", "/api/v1/bundle/export", atok, map[string]any{"password": pw, "passphrase": "a long passphrase"}); code != 403 {
		t.Errorf("an admin exported a bundle: %d", code)
	}
	if len(got) != n {
		t.Errorf("a refused request reached the gateway: %+v", got[n:])
	}
}

// SNMP through the API (D244): settings and users in the candidate, and a
// passphrase never sent out.
func TestSNMPThroughTheAPI(t *testing.T) {
	e := setup(t)
	held := "schema_version: 1\n"
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpShow:
			return &control.Response{OK: true, Text: held}, nil
		case control.OpLoad:
			held = r.Text
			return &control.Response{OK: true}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.create("alice", accounts.RoleAdmin)
	e.create("oscar", accounts.RoleOperator)
	admin, _ := e.loginFully("alice")
	oper, _ := e.loginFully("oscar")
	code, out := e.call(webUID, "GET", "/api/v1/snmp", oper, nil)
	if code != 200 || out["enabled"] != false || len(out["users"].([]any)) != 0 || len(out["managers"].([]any)) != 0 {
		t.Fatalf("at first: %d %v", code, out)
	}
	user := map[string]any{"name": "nms", "comment": "the NMS", "auth": "sha256", "privacy": "aes128", "auth_password": "authpass-1", "privacy_password": "privpass-1"}
	if code, _ := e.call(webUID, "PUT", "/api/v1/snmp/users/nms", oper, user); code != http.StatusForbidden {
		t.Errorf("an operator added a user: %d", code)
	}
	if code, out := e.call(webUID, "PUT", "/api/v1/snmp/users/nms", admin, user); code != 200 || out["saved"] != true {
		t.Fatalf("add: %d %v", code, out)
	}
	// The defaults are not written out; the passphrases are in the file and not in what is read.
	if !strings.Contains(held, "auth_password: authpass-1") || strings.Contains(held, "auth: sha256") || strings.Contains(held, "privacy: aes128") {
		t.Errorf("the file:\n%s", held)
	}
	_, out = e.call(webUID, "GET", "/api/v1/snmp", oper, nil)
	u := out["users"].([]any)[0].(map[string]any)
	if u["name"] != "nms" || u["auth"] != "sha256" || u["privacy"] != "aes128" || u["auth_password"] != "********" || u["privacy_password"] != "********" {
		t.Errorf("the user as read: %v", u)
	}
	// A change that leaves a passphrase as the placeholder keeps it.
	user["auth"], user["auth_password"], user["privacy_password"] = "sha512", "********", "newprivpass-2"
	if code, _ := e.call(webUID, "PUT", "/api/v1/snmp/users/nms", admin, user); code != 200 {
		t.Fatalf("change: %d", code)
	}
	if !strings.Contains(held, "auth_password: authpass-1") || !strings.Contains(held, "privacy_password: newprivpass-2") || !strings.Contains(held, "auth: sha512") {
		t.Errorf("after a change:\n%s", held)
	}
	// A new user cannot be made of placeholders.
	if code, _ := e.call(webUID, "PUT", "/api/v1/snmp/users/other", admin, map[string]any{"name": "other", "auth_password": "********", "privacy_password": "********"}); code != http.StatusBadRequest {
		t.Errorf("a new user without passphrases: %d", code)
	}
	// The settings keep the users.
	if code, _ := e.call(webUID, "PUT", "/api/v1/snmp", admin, map[string]any{"enabled": true, "contact": "noc", "location": "Rack 4", "managers": []string{"172.30.10.5"}}); code != 200 {
		t.Fatalf("settings: %d", code)
	}
	if !strings.Contains(held, "enabled: true") || !strings.Contains(held, "- 172.30.10.5") || !strings.Contains(held, "name: nms") {
		t.Errorf("after the settings:\n%s", held)
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/snmp/users/nobody", admin, nil); code != http.StatusNotFound {
		t.Errorf("deleting a user that is not there: %d", code)
	}
	if code, _ := e.call(webUID, "DELETE", "/api/v1/snmp/users/nms", admin, nil); code != 200 || strings.Contains(held, "name: nms") {
		t.Errorf("delete: %d\n%s", code, held)
	}
	// With nothing set, nothing is in the file.
	e.call(webUID, "PUT", "/api/v1/snmp", admin, map[string]any{})
	if strings.Contains(held, "snmp:") {
		t.Errorf("empty SNMP is still in the file:\n%s", held)
	}
}

// The key the peer sends (D301) is write-only like the other; a request
// that does not name it leaves it as it is, and "" removes it.
func TestTheKeyThePeerSends(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	get := func() map[string]any {
		t.Helper()
		_, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
		return out["connections"].([]any)[0].(map[string]any)
	}
	put := func(conn map[string]any) string {
		t.Helper()
		if code, out := e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, conn); code != 200 || out["saved"] != true {
			t.Fatalf("%d %v", code, out)
		}
		return (*asked)[len(*asked)-1].Text
	}
	conn := get()
	if conn["peer_psk"] != "" {
		t.Fatalf("%v", conn["peer_psk"])
	}
	conn["peer_psk"] = "the-peers-own-key"
	if sent := put(conn); !strings.Contains(sent, "peer_psk: the-peers-own-key") || !strings.Contains(sent, "the-real-secret-key") {
		t.Fatalf("%s", sent)
	}
	conn = get()
	if conn["peer_psk"] != config.Redacted || conn["psk"] != config.Redacted {
		t.Fatalf("shown: %v %v", conn["psk"], conn["peer_psk"])
	}
	// Sent back with the placeholder, or by a client that does not know it.
	if sent := put(conn); !strings.Contains(sent, "peer_psk: the-peers-own-key") {
		t.Fatalf("placeholder: %s", sent)
	}
	delete(conn, "peer_psk")
	if sent := put(conn); !strings.Contains(sent, "peer_psk: the-peers-own-key") {
		t.Fatalf("left out: %s", sent)
	}
	conn["peer_psk"] = ""
	if sent := put(conn); strings.Contains(sent, "peer_psk") {
		t.Fatalf("not removed: %s", sent)
	}
}

// A login whose password is accepted asks vgwd to keep a first conversion
// that waits for its confirmation (D305); a refused one does not.
func TestLoginConfirmsTheConversion(t *testing.T) {
	e := setup(t)
	asked := configBackend(e)
	e.create("alice", accounts.RoleAdmin)
	conversion := func() int {
		n := 0
		for _, r := range *asked {
			if r.Op == control.OpConfirm && r.Sub == control.ConfirmConversion {
				n++
			}
		}
		return n
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/login", "", map[string]string{"name": "alice", "password": "wrong-password-here"}); code == 200 {
		t.Fatal("a wrong password was taken")
	}
	if n := conversion(); n != 0 {
		t.Fatalf("a refused login confirmed: %d", n)
	}
	e.loginFully("alice")
	if n := conversion(); n != 1 {
		t.Fatalf("the login asked %d times", n)
	}
}

// A peer's request signed by a CA of the gateway, and revoked (D323): for
// those who may configure; what is not a request does not reach root's
// process; a certificate it signed is shown by its CA and serial.
func TestPKISignThroughTheAPI(t *testing.T) {
	e := setup(t)
	var asked []control.Request
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		asked = append(asked, r)
		return &control.Response{OK: true, Text: "-----BEGIN CERTIFICATE-----"}, nil
	}
	e.create("adm", accounts.RoleAdmin)
	e.create("ro", accounts.RoleReadOnly)
	atok, _ := e.loginFully("adm")
	rtok, _ := e.loginFully("ro")
	key, _ := pki.GenerateKey(pki.ECDSAP256)
	csr, _ := pki.CreateCSR(key, pki.Subject{CN: "asa.example.net"}, nil)
	sign := map[string]any{"action": "sign", "name": "asa-hq", "ca": "site-ca", "pem": string(csr), "sans": []string{"asa.example.net"}}
	if code, _ := e.call(webUID, "POST", "/api/v1/pki", rtok, sign); code != http.StatusForbidden {
		t.Fatalf("read-only signed a request: %d", code)
	}
	code, out := e.call(webUID, "POST", "/api/v1/pki", atok, sign)
	if code != 200 || out["pem"] != "-----BEGIN CERTIFICATE-----" {
		t.Fatalf("sign: %d %v", code, out)
	}
	if last := asked[len(asked)-1]; last.Sub != control.PKISign || last.CA != "site-ca" || last.Name != "asa-hq" || last.PEM != string(csr) || last.SANs[0] != "asa.example.net" {
		t.Fatalf("%+v", last)
	}
	n := len(asked)
	junk := map[string]any{"action": "sign", "name": "x", "ca": "site-ca", "pem": "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n"}
	if code, _ := e.call(webUID, "POST", "/api/v1/pki", atok, junk); code != http.StatusBadRequest || len(asked) != n {
		t.Fatalf("junk: %d, reached the backend: %v", code, len(asked) != n)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/pki", rtok, map[string]any{"action": "show", "ca": "site-ca", "name": "1F"}); code != 200 {
		t.Fatalf("read-only may look at a signed certificate: %d", code)
	}
	if last := asked[len(asked)-1]; last.Sub != control.PKIShow || last.CA != "site-ca" || last.Name != "1F" {
		t.Fatalf("%+v", last)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/pki", rtok, map[string]any{"action": "revoke", "ca": "site-ca", "name": "1F"}); code != http.StatusForbidden {
		t.Fatalf("read-only revoked: %d", code)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/pki", atok, map[string]any{"action": "revoke", "ca": "site-ca", "name": "1F"}); code != 200 {
		t.Fatalf("revoke: %d", code)
	}
	if last := asked[len(asked)-1]; last.Sub != control.PKIRevoke || last.CA != "site-ca" || last.Name != "1F" {
		t.Fatalf("%+v", last)
	}
	// A CA's revocation list signed again now (D342): admins, as revoking.
	renew := map[string]any{"action": "renew-crl", "name": "site-ca"}
	if code, _ := e.call(webUID, "POST", "/api/v1/pki", rtok, renew); code != http.StatusForbidden {
		t.Fatalf("read-only signed a CRL: %d", code)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/pki", atok, renew); code != 200 {
		t.Fatalf("renew-crl: %d", code)
	}
	if last := asked[len(asked)-1]; last.Sub != control.PKIRenewCRL || last.Name != "site-ca" {
		t.Fatalf("%+v", last)
	}
}
