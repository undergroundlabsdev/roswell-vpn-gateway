// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/cfgstore"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// storeBackend is vgwd's side of the configuration, with its own store.
func storeBackend(t *testing.T, e *env, text string) (*cfgstore.Store, *[]control.Request) {
	t.Helper()
	st, err := cfgstore.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	st.SetGateway("11111111-1111-4111-8111-111111111111", "gw1")
	parse := func(text string) *config.Config {
		c, err := config.ParseFor([]byte(text), "11111111-1111-4111-8111-111111111111", "gw1")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := st.Promote(parse(text), time.Now(), "the test"); err != nil {
		t.Fatal(err)
	}
	asked := []control.Request{}
	var mu sync.Mutex // vgwd's
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, r)
		switch r.Op {
		case control.OpShow:
			get := st.Candidate
			if r.Which == "running" {
				get = st.Running
			}
			c, err := get()
			if err != nil {
				return nil, err
			}
			b, err := c.Marshal()
			return &control.Response{OK: true, Text: string(b), Gateway: c.Gateway(), GatewayName: c.GatewayName(), Pending: st.Pending(), CandidateRevision: st.CandidateRevision()}, err
		case control.OpLoad:
			if r.Base != 0 && r.Base != st.CandidateRevision() {
				return &control.Response{Error: "changed meanwhile", Changed: true, CandidateRevision: st.CandidateRevision()}, nil
			}
			c := parse(r.Text)
			err := st.PutCandidate(c, r.By, r.Typed)
			var problems []string
			for _, p := range c.Validate() {
				problems = append(problems, p.String())
			}
			return &control.Response{OK: true, Problems: problems, Pending: st.Pending(), CandidateRevision: st.CandidateRevision()}, err
		case control.OpDiscard:
			return &control.Response{OK: true}, st.DiscardBy(r.By)
		}
		return &control.Response{OK: true}, nil
	}
	return st, &asked
}

// full has one of every secret there is.
const full = stored + `
  - name: two-keys
    outside_interface: OUT-0001
    local_address: 192.0.2.1
    peer_address: 192.0.2.4
    auth: {local: {method: psk}, peer: {method: psk}, psk: our-own-secret-key, peer_psk: the-peers-secret-key}
    ike_profile: p1-Roswell-Default
    ipsec_profile: p2-Roswell-Default
    tunnel_interface: TUN-0002
bgp_peer_profiles:
  - {name: PP, remote_as: 65010, password: the-profile-password}
snmp:
  users: [{name: nms, auth_password: snmp-authpass, privacy_password: snmp-privpass}]
backups: {server: backup.lab.test, user: roswell, directory: /srv/b, host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl", schedule: daily, time: "02:30", passphrase: the-passphrase-of-it}
login_notice: "Keep out"
login_images: {background: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa}
admin_authentication:
  ldap: {enabled: true, servers: [ldap.lab.test], bind_dn: "cn=gateway,dc=lab,dc=test", bind_password: the-search-password, base_dn: "dc=lab,dc=test", roles: [{group: "cn=vpn-admins,dc=lab,dc=test", role: superuser}]}
  radius: {enabled: true, servers: [radius.lab.test], secret: the-radius-secret-1, roles: [{value: noc, role: operator}]}
  tacacs: {enabled: true, servers: [tacacs.lab.test], secret: the-tacacs-secret-1, roles: [{value: "15", role: superuser}]}
`

func fullText() string {
	return strings.NewReplacer("tunnel_interfaces: [{id: 1, virtual_router: VR-01}]", "tunnel_interfaces: [{id: 1, virtual_router: VR-01}, {id: 2, virtual_router: VR-01}]",
		"virtual_routers: [{name: VR-01}]", "virtual_routers:\n  - name: VR-01\n    bgp: {asn: 65001, router_id: 10.0.0.1, neighbors: [{address: 169.254.1.2, remote_as: 65010, password: the-neighbor-password}]}\n    ospf: {interfaces: [{interface: TUN-0001, area: \"0\", key: the-ospf-key, key_id: 1}]}\n").Replace(full)
}

var allSecrets = []string{"the-real-secret-key", "our-own-secret-key", "the-peers-secret-key", "the-profile-password", "snmp-authpass", "snmp-privpass",
	"the-passphrase-of-it", "the-search-password", "the-radius-secret-1", "the-tacacs-secret-1", "the-neighbor-password", "the-ospf-key"}

// F33, F51 (D363): an admin who is no superuser is given the text without
// where admins are known, can change the rest and save it, and learns
// nothing about a superuser's secrets by typing guesses.
func TestTheTextOfRolesBelowSuperuser(t *testing.T) {
	e := setup(t)
	st, asked := storeBackend(t, e, fullText())
	toks := map[string]string{}
	for _, role := range []string{accounts.RoleSuperuser, accounts.RoleAdmin, accounts.RoleOperator, accounts.RoleReadOnly} {
		name := strings.ReplaceAll(role, "-", "")
		e.create(name, role)
		toks[role], _ = e.loginFully(name)
	}
	for role, tok := range toks {
		for _, which := range []string{"running", "candidate", "revision?id=x"} {
			_, out := e.call(webUID, "GET", "/api/v1/config/"+which, tok, nil)
			text := fmt.Sprint(out["text"])
			for _, secret := range allSecrets {
				if strings.Contains(text, secret) {
					t.Errorf("%s reads %s in the %s configuration", role, secret, which)
				}
			}
			for _, s := range []string{"ldap.lab.test", "radius.lab.test", "tacacs.lab.test", "vpn-admins", "cn=gateway"} {
				if strings.Contains(text, s) != (role == accounts.RoleSuperuser) && which != "revision?id=x" {
					t.Errorf("%s, %s configuration: %s shown: %v", role, which, s, strings.Contains(text, s))
				}
			}
			if strings.Contains(text, config.NotShown) != (role != accounts.RoleSuperuser) && which != "revision?id=x" {
				t.Errorf("%s: is told of what is not shown: %v", role, role == accounts.RoleSuperuser)
			}
		}
	}
	admin := toks[accounts.RoleAdmin]
	put := func(text string) map[string]any {
		t.Helper()
		code, out := e.call(webUID, "PUT", "/api/v1/config/candidate", admin, map[string]string{"text": text})
		if code != 200 {
			t.Fatalf("%d %v", code, out)
		}
		delete(out, "revision")
		return out
	}
	_, out := e.call(webUID, "GET", "/api/v1/config/candidate", admin, nil)
	text := out["text"].(string)
	if out := put(strings.Replace(text, "name: PP", "name: PQ\n    comment: renamed\n    password: another-password\n  - name: PP", 1)); out["saved"] != true {
		t.Fatalf("an admin's change elsewhere: %v", out)
	}
	c, _ := st.Candidate()
	b, _ := c.Marshal()
	for _, s := range append([]string{"ldap.lab.test", "vpn-admins", "renamed"}, allSecrets...) {
		if !strings.Contains(string(b), s) {
			t.Errorf("after an admin saved the text, %s is gone", s)
		}
	}
	// The passphrase of the backups: right or wrong, the same refusal.
	n := len(*asked)
	var answers []string
	for _, guess := range []string{"the-passphrase-of-it", "some-other-passphrase"} {
		i := strings.Index(text, "backups:")
		answers = append(answers, fmt.Sprint(put(text[:i]+strings.Replace(text[i:], "passphrase: '********'", "passphrase: "+guess, 1))))
	}
	if answers[0] != answers[1] || !strings.Contains(answers[0], "only a superuser can change the scheduled backups") {
		t.Errorf("a right guess: %s\na wrong one: %s", answers[0], answers[1])
	}
	// The others are not in the text: put in, with the right secret or
	// another, they are refused alike.
	answers = nil
	for _, secret := range []string{"the-radius-secret-1", "another-secret-16", "'********'"} {
		answers = append(answers, fmt.Sprint(put(text+"admin_authentication:\n  radius:\n    enabled: true\n    servers:\n      - radius.lab.test\n    secret: "+secret+"\n    roles:\n      - value: noc\n        role: operator\n")))
	}
	if answers[0] != answers[1] || answers[0] != answers[2] || !strings.Contains(answers[0], "only a superuser can change LDAP, RADIUS and TACACS+") {
		t.Errorf("%v", answers)
	}
	// F36, F77: nor the pictures and the notice of the login page.
	for part, said := range map[string]string{"login_images:": "only a superuser can change the pictures of the login page", "login_notice:": "only a superuser can change the login notice"} {
		i := strings.Index(text, part)
		j := i + strings.Index(text[i:], "\n") + 1
		for strings.HasPrefix(text[j:], " ") {
			j += strings.Index(text[j:], "\n") + 1
		}
		if out := put(text[:i] + text[j:]); out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), said) {
			t.Errorf("%s taken out: %v", part, out)
		}
	}
	for _, r := range (*asked)[n:] {
		if r.Op == control.OpLoad {
			t.Error("a refused text was sent on to vgwd")
		}
	}
}

// F58, F57 (D363): whoever types a secret is answered alike whether it is
// the one that is stored, on every way in: the change counts as one until
// it is committed or discarded.
func TestATypedSecretIsAlwaysAChange(t *testing.T) {
	e := setup(t)
	st, _ := storeBackend(t, e, fullText())
	e.create("root2", accounts.RoleSuperuser)
	tok, _ := e.loginFully("root2")
	get := func(path string) map[string]any {
		t.Helper()
		code, out := e.call(webUID, "GET", path, tok, nil)
		if code != 200 {
			t.Fatalf("%s: %d %v", path, code, out)
		}
		return out
	}
	first := func(list any, name string) map[string]any {
		t.Helper()
		for _, x := range list.([]any) {
			if m := x.(map[string]any); name == "" || m["name"] == name {
				return m
			}
		}
		t.Fatalf("no %s", name)
		return nil
	}
	type put struct {
		path string
		// body is what the page sends back, with one secret as given.
		body func(secret string) map[string]any
		is   string
	}
	vpn := func(name, field, is string) put {
		return put{"/api/v1/vpn/" + name, func(s string) map[string]any {
			v := first(get("/api/v1/vpn")["connections"], name)
			v[field] = s
			return v
		}, is}
	}
	auth := func(kind, field, is string) put {
		return put{"/api/v1/authentication/" + kind, func(s string) map[string]any {
			v := get("/api/v1/authentication/" + kind)[kind].(map[string]any)
			v[field] = s
			return v
		}, is}
	}
	vr := func(set func(vr map[string]any, s string), is string) put {
		return put{"/api/v1/virtual-routers/VR-01", func(s string) map[string]any {
			v := first(get("/api/v1/network")["virtual_routers"], "VR-01")
			delete(v, "interfaces")
			delete(v, "tunnel_nat")
			set(v, s)
			return v
		}, is}
	}
	raw := func(is string, after string) put {
		return put{"/api/v1/config/candidate", func(s string) map[string]any {
			text := get("/api/v1/config/candidate")["text"].(string)
			i := strings.Index(text, after)
			if s == config.Redacted {
				s = "'" + s + "'"
			}
			return map[string]any{"text": text[:i] + strings.Replace(text[i:], "'********'", s, 1), "password": pw}
		}, is}
	}
	cases := map[string]put{
		"VPN key":         vpn("site-b", "psk", "the-real-secret-key"),
		"VPN key of two":  vpn("two-keys", "psk", "our-own-secret-key"),
		"VPN key, peer's": vpn("two-keys", "peer_psk", "the-peers-secret-key"),
		"LDAP":            auth("ldap", "bind_password", "the-search-password"),
		"RADIUS":          auth("radius", "secret", "the-radius-secret-1"),
		"TACACS+":         auth("tacacs", "secret", "the-tacacs-secret-1"),
		"raw, VPN key":    raw("the-real-secret-key", "name: site-b"),
		"raw, RADIUS":     raw("the-radius-secret-1", "radius:"),
		"raw, OSPF":       raw("the-ospf-key", "ospf:"),
		"raw, BGP":        raw("the-neighbor-password", "neighbors:"),
		"raw, passphrase": raw("the-passphrase-of-it", "passphrase:"),
		"BGP neighbor":    vr(func(v map[string]any, s string) { first(v["bgp"].(map[string]any)["neighbors"], "")["password"] = s }, "the-neighbor-password"),
		"OSPF":            vr(func(v map[string]any, s string) { first(v["ospf"].(map[string]any)["interfaces"], "")["key"] = s }, "the-ospf-key"),
		"BGP peer profile": {"/api/v1/bgp-peer-profiles/PP", func(s string) map[string]any {
			v := first(get("/api/v1/network")["bgp_peer_profiles"], "PP")
			delete(v, "used_by")
			v["password"] = s
			return v
		}, "the-profile-password"},
		"SNMP": {"/api/v1/snmp/users/nms", func(s string) map[string]any {
			v := first(get("/api/v1/snmp")["users"], "nms")
			v["auth_password"] = s
			return v
		}, "snmp-authpass"},
		"SNMP privacy": {"/api/v1/snmp/users/nms", func(s string) map[string]any {
			v := first(get("/api/v1/snmp")["users"], "nms")
			v["privacy_password"] = s
			return v
		}, "snmp-privpass"},
		"backups": {"/api/v1/backups", func(s string) map[string]any {
			v := get("/api/v1/backups")["backups"].(map[string]any)
			v["passphrase"], v["password"] = s, pw
			return v
		}, "the-passphrase-of-it"},
	}
	for what, c := range cases {
		// (Saving a Virtual Router writes out what was left to its defaults.)
		plain := c.path != "/api/v1/virtual-routers/VR-01"
		answer := func(secret string) string {
			t.Helper()
			if err := st.Discard(); err != nil {
				t.Fatal(err)
			}
			code, out := e.call(webUID, "PUT", c.path, tok, c.body(secret))
			if code != 200 || out["saved"] != true {
				t.Fatalf("%s: %d %v", what, code, out)
			}
			delete(out, "revision")
			return fmt.Sprint(out, get("/api/v1/config/candidate")["pending"], get("/api/v1/config/revisions")["pending"])
		}
		kept, right, wrong := answer(config.Redacted), answer(c.is), answer(strings.Repeat("x", 5)+c.is[5:])
		if right != wrong || !strings.Contains(right, "pending:true") {
			t.Errorf("%s: the stored secret typed: %s\nanother: %s", what, right, wrong)
		}
		if plain && !strings.Contains(kept, "pending:false") {
			t.Errorf("%s: saved without a change it counts as one: %s", what, kept)
		}
	}
	// Two keys that must differ, with one of them stored.
	for _, c := range []put{vpn("two-keys", "peer_psk", "our-own-secret-key"), vpn("two-keys", "psk", "the-peers-secret-key"), cases["SNMP"], cases["SNMP privacy"]} {
		other := map[string]string{"snmp-authpass": "snmp-privpass", "snmp-privpass": "snmp-authpass"}[c.is]
		if other == "" {
			other = c.is
		}
		if code, out := e.call(webUID, "PUT", c.path, tok, c.body(other)); code != 200 || out["saved"] != true || strings.Contains(fmt.Sprint(out["problems"]), "same") || strings.Contains(fmt.Sprint(out["problems"]), "differ") {
			t.Errorf("%s: told that the other is %s: %v", c.path, other, out)
		}
		_ = st.Discard()
	}
	// Both typed: said.
	v := first(get("/api/v1/vpn")["connections"], "two-keys")
	v["psk"], v["peer_psk"] = "one-and-the-same", "one-and-the-same"
	if _, out := e.call(webUID, "PUT", "/api/v1/vpn/two-keys", tok, v); out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), "are the same") {
		t.Errorf("two keys typed alike: %v", out)
	}
	u := map[string]any{"name": "nms", "auth_password": "one-and-the-same", "privacy_password": "one-and-the-same"}
	if _, out := e.call(webUID, "PUT", "/api/v1/snmp/users/nms", tok, u); out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), "must be different") {
		t.Errorf("two passphrases typed alike: %v", out)
	}
	// The question for the password does not tell either.
	for _, secret := range []string{"the-passphrase-of-it", "xxx-passphrase-of-it"} {
		b := cases["backups"].body(secret)
		delete(b, "password")
		if code, _ := e.call(webUID, "PUT", "/api/v1/backups", tok, b); code != http.StatusForbidden {
			t.Errorf("the passphrase %s typed without the password of the account: %d", secret, code)
		}
		b = cases["raw, passphrase"].body(secret)
		delete(b, "password")
		if code, _ := e.call(webUID, "PUT", "/api/v1/config/candidate", tok, b); code != http.StatusForbidden {
			t.Errorf("the passphrase %s in the text without the password of the account: %d", secret, code)
		}
	}
}

// callAs is call with the revision a change was made from.
func (e *env) callAs(seen, method, path, token string, body any) (int, map[string]any) {
	e.t.Helper()
	was := e.h
	defer func() { e.h = was }()
	e.h = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("If-Match", seen)
		was.ServeHTTP(w, r)
	})
	return e.call(webUID, method, path, token, body)
}

// F50 (D363): a change says which candidate it was made from, and vgwd is
// told that and who asks; between reading the candidate and writing it
// nobody comes in.
func TestAChangeSaysWhatItWasMadeFrom(t *testing.T) {
	e := setup(t)
	st, asked := storeBackend(t, e, stored)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	_, out := e.call(webUID, "GET", "/api/v1/config/candidate", tok, nil)
	rev := st.CandidateRevision()
	if out["revision"] != float64(rev) {
		t.Fatalf("the text comes with revision %v, not %d", out["revision"], rev)
	}
	text := out["text"].(string)
	last := func() control.Request {
		for i := len(*asked) - 1; ; i-- {
			if op := (*asked)[i].Op; op != control.OpShow && op != control.OpAdminAuth {
				return (*asked)[i]
			}
		}
	}
	tag := map[string]any{"name": "prod", "color": "red"}
	if code, out := e.callAs(fmt.Sprintf("%q", fmt.Sprint(rev)), "PUT", "/api/v1/tags/prod", tok, tag); code != 200 || out["revision"] != float64(rev+1) {
		t.Fatalf("%d %v", code, out)
	}
	if r := last(); r.Seen != rev || r.Base != rev || r.By != "alice" || r.Role != "admin" || r.Typed {
		t.Errorf("vgwd was asked with %+v", r)
	}
	// Somebody writes between this request's reading and writing.
	inner, once := e.s.Backend, true
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Op == control.OpLoad && once {
			once = false
			c, _ := st.Candidate()
			notice := "a superuser's change"
			c.LoginNotice = &notice
			if err := st.PutCandidate(c, "root2", false); err != nil {
				t.Error(err)
			}
		}
		return inner(r)
	}
	if code, out := e.call(webUID, "PUT", "/api/v1/tags/lab", tok, map[string]any{"name": "lab", "color": "red"}); code != http.StatusConflict || out["error"] != "changed" || out["revision"] != float64(st.CandidateRevision()) {
		t.Errorf("a change over another's: %d %v", code, out)
	}
	if c, _ := st.Candidate(); c.LoginNotice == nil {
		t.Error("the other change is undone")
	}
	// The whole text: from the candidate it was made from, or not at all.
	if code, out := e.callAs(fmt.Sprint(rev), "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": text}); code != http.StatusConflict {
		t.Errorf("an old text: %d %v", code, out)
	}
	for _, act := range []string{"discard", "load-revision"} {
		if e.callAs("7", "POST", "/api/v1/config/"+act, tok, map[string]string{"id": "x"}); last().Seen != 7 {
			t.Errorf("%s: %+v", act, last())
		}
	}
	for header, want := range map[string]int{"": 0, "x": 0, "-3": 0, `"12"`: 12, " 12 ": 12, "*": 0} {
		r, _ := http.NewRequest("PUT", "/", nil)
		r.Header.Set("If-Match", header)
		if got := seen(r); got != want {
			t.Errorf("If-Match: %q is %d, want %d", header, got, want)
		}
	}
}

// A button pressed twice, or two windows, save one after the other.
func TestChangesAtTheSameMomentTakeTurns(t *testing.T) {
	e := setup(t)
	st, _ := storeBackend(t, e, stored)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	inner := e.s.Backend
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		resp, err := inner(r)
		time.Sleep(time.Millisecond)
		return resp, err
	}
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := fmt.Sprint("tag", i)
			if code, out := e.call(webUID, "PUT", "/api/v1/tags/"+name, tok, map[string]any{"name": name, "color": "red"}); code != 200 {
				t.Errorf("%s: %d %v", name, code, out)
			}
		}()
	}
	wg.Wait()
	if c, _ := st.Candidate(); len(c.Tags) != 20 {
		t.Errorf("%d of 20 changes are there", len(c.Tags))
	}
}

// What a page only a superuser may use changes in the configuration is a
// superuser's in the raw editor and in a kept revision too (F36, F77): a
// new page of that kind needs its part in config.SuperuserParts, and a line
// here.
func TestEverySuperuserPageHasItsPart(t *testing.T) {
	want := map[string]string{"ldapPut": "LDAP", "radiusPut": "RADIUS", "tacacsPut": "TACACS+", "loginNoticePut": "login notice", "loginImagePut": "pictures", "loginImageDelete": "pictures", "backupsPut": "backups"}
	files, _ := filepath.Glob("*.go")
	fn := regexp.MustCompile(`(?ms)^func \(s \*Server\) (\w+)\(.*?^}`)
	var found []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range fn.FindAllSubmatch(src, -1) {
			if body := string(m[0]); strings.Contains(body, "sess, isSuper)") && regexp.MustCompile(`s\.store(Auth)?\(w, r, sess, c\)`).MatchString(body) {
				found = append(found, string(m[1]))
				if want[string(m[1])] == "" {
					t.Errorf("%s in %s changes a superuser's part of the configuration that SuperuserParts may not know", m[1], f)
				}
			}
		}
	}
	sort.Strings(found)
	if len(found) != len(want) {
		t.Errorf("found %v", found)
	}
	parse := func(text string) *config.Config {
		c, err := config.Parse([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	none := parse(stored)
	for part, text := range map[string]string{"LDAP": "admin_authentication: {ldap: {base_dn: x}}", "RADIUS": "admin_authentication: {radius: {servers: [x]}}", "TACACS+": "admin_authentication: {tacacs: {servers: [x]}}",
		"login notice": "login_notice: x", "pictures": "login_images: {logo: x}", "backups": "backups: {server: x}"} {
		if got := strings.Join(parse(stored+text+"\n").SuperuserParts(none), ", "); !strings.Contains(got, part) {
			t.Errorf("%s: %q", part, got)
		}
	}
}

// F59 (D363), on the pages: another peer address or identity asks for the
// key again, and an address object that moves takes it out.
func TestAKeptKeyIsNotLedElsewhere(t *testing.T) {
	e := setup(t)
	st, _ := storeBackend(t, e, strings.Replace(stored, "peer_address: 192.0.2.3", "peer_address: site-b-gw", 1)+"addresses: [{name: site-b-gw, value: 192.0.2.3}]\n")
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	key := func() string { c, _ := st.Candidate(); return c.VPNConnections[0].Auth.PSK }
	vpn := func(change map[string]any) map[string]any {
		t.Helper()
		_, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
		v := out["connections"].([]any)[0].(map[string]any)
		for k, x := range change {
			v[k] = x
		}
		_, out = e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, v)
		return out
	}
	for what, change := range map[string]map[string]any{"the peer's address": {"peer_address": "198.51.100.66"}, "the peer's identity": {"peer_id_type": "fqdn", "peer_id": "x.example.com"},
		"one's own identity": {"local_id_type": "fqdn", "local_id": "x.example.com"}} {
		if out := vpn(change); out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), "type its pre-shared key again") {
			t.Errorf("%s: %v", what, out)
		}
		change["psk"] = "a-key-that-was-typed"
		if out := vpn(change); out["saved"] != true || key() != "a-key-that-was-typed" {
			t.Errorf("%s, with a key: %v", what, out)
		}
		_ = st.Discard()
	}
	if out := vpn(map[string]any{"comment": "hello"}); out["saved"] != true || key() != "the-real-secret-key" {
		t.Errorf("a comment: %v", out)
	}
	addr := map[string]any{"name": "site-b-gw", "value": "198.51.100.66"}
	if _, out := e.call(webUID, "PUT", "/api/v1/addresses/site-b-gw", tok, addr); out["saved"] != true || !strings.Contains(fmt.Sprint(out["problems"]), "VPN Connection site-b: the peer has a different address now") || key() != "" {
		t.Errorf("the address object: %v", out)
	}
	if out := vpn(map[string]any{"psk": config.Redacted}); out["saved"] != false {
		t.Errorf("the key is back: %v", out)
	}
	addr["value"] = "192.0.2.3"
	e.call(webUID, "PUT", "/api/v1/addresses/site-b-gw", tok, addr)
	if out := vpn(map[string]any{"psk": config.Redacted}); out["saved"] != true || key() != "the-real-secret-key" {
		t.Errorf("back at the address it was entered for: %v", out)
	}
}

// A key that a moved address took out comes back with the address, without
// a word about it from the page (D365): who was never given it could not
// commit again without discarding everything.
func TestAKeyComesBackWithItsAddress(t *testing.T) {
	e := setup(t)
	st, _ := storeBackend(t, e, strings.NewReplacer("peer_address: 192.0.2.3", "peer_address: site-b-gw", "psk: the-real-secret-key", "psk: the-real-secret-key, peer_psk: the-peers-own-key").Replace(stored)+"addresses: [{name: site-b-gw, value: 192.0.2.3}]\n")
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	auth := func() string { c, _ := st.Candidate(); a := c.VPNConnections[0].Auth; return a.PSK + " " + a.PeerPSK }
	const both = "the-real-secret-key the-peers-own-key"
	addr := func(method, value string) {
		t.Helper()
		if code, out := e.call(webUID, method, "/api/v1/addresses/site-b-gw", tok, map[string]any{"name": "site-b-gw", "value": value}); code != 200 || out["saved"] != true {
			t.Fatalf("%d %v", code, out)
		}
	}
	// As the page sends it: no placeholder where the candidate has no key.
	vpn := func(change map[string]any) {
		t.Helper()
		_, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
		v := out["connections"].([]any)[0].(map[string]any)
		for k, x := range change {
			v[k] = x
		}
		if _, out = e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, v); out["saved"] != true {
			t.Fatalf("%v", out)
		}
	}
	addr("PUT", "198.51.100.66")
	if auth() != " " {
		t.Fatalf("the key went along: %q", auth())
	}
	vpn(map[string]any{"comment": "changed meanwhile"})
	if auth() != " " {
		t.Errorf("a save elsewhere brought the key to the new address: %q", auth())
	}
	addr("PUT", "192.0.2.3")
	if auth() != both {
		t.Errorf("the address is back, the keys are not: %q", auth())
	}
	addr("DELETE", "")
	if auth() != " " {
		t.Errorf("the object is gone, the key is not: %q", auth())
	}
	vpn(map[string]any{"peer_address": "192.0.2.3"})
	if auth() != both {
		t.Errorf("the address itself in the VPN Connection: %q", auth())
	}
	// Not with another identity.
	addr("PUT", "192.0.2.3")
	vpn(map[string]any{"peer_address": "site-b-gw"})
	addr("PUT", "198.51.100.66")
	vpn(map[string]any{"peer_id_type": "fqdn", "peer_id": "x.example.com"})
	if addr("PUT", "192.0.2.3"); auth() != " " {
		t.Errorf("another identity: %q", auth())
	}
}

// F59's Local ID is not changed in two steps either (D365): by taking this
// gateway's end away in one save and making it anew in the next. An end that
// never was may have any.
func TestAKeptKeyIsNotLedElsewhereInTwoSteps(t *testing.T) {
	e := setup(t)
	st, _ := storeBackend(t, e, stored)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	key := func() string { c, _ := st.Candidate(); return c.VPNConnections[0].Auth.PSK }
	vpn := func(outside, local, id string, change map[string]any) map[string]any {
		t.Helper()
		_, out := e.call(webUID, "GET", "/api/v1/vpn", tok, nil)
		v := out["connections"].([]any)[0].(map[string]any)
		v["outside_interface"], v["local_address"], v["local_id_type"], v["local_id"] = outside, local, "fqdn", id
		for k, x := range change {
			v[k] = x
		}
		_, out = e.call(webUID, "PUT", "/api/v1/vpn/site-b", tok, v)
		return out
	}
	const out1, addr, other = "OUT-0001", "192.0.2.1", "x.example.com"
	refused := func(what string, out map[string]any) {
		t.Helper()
		if out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), "type its pre-shared key again") {
			t.Errorf("%s: %v", what, out)
		}
	}
	kept := func(what string, out map[string]any) {
		t.Helper()
		if out["saved"] != true || key() != "the-real-secret-key" {
			t.Errorf("%s: %v", what, out)
		}
	}
	refused("another identity without an end", vpn("", "", other, nil))
	kept("the end taken away", vpn("", "", "", nil))
	refused("and made again with another identity", vpn(out1, addr, other, nil))
	kept("and made again as it was", vpn(out1, addr, "", nil))
	// What runs does not know it: another admin entered the key and the
	// identity in the candidate just now.
	_ = st.Discard()
	if out := vpn(out1, addr, "theirs.example.com", map[string]any{"name": "site-b", "psk": "the-real-secret-key"}); out["saved"] != true {
		t.Fatalf("%v", out)
	}
	run, _ := st.Running()
	with, without := run.VPNConnections, *run
	without.VPNConnections = nil
	cand, _ := st.Candidate()
	if err := st.Promote(&without, time.Now(), "the test"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCandidate(cand); err != nil {
		t.Fatal(err)
	}
	refused("the only end there is, taken away", vpn("", "", "", nil))
	kept("a comment", vpn(out1, addr, "theirs.example.com", map[string]any{"comment": "x"}))
	// Where no configuration has an end, one is added.
	_ = st.Discard()
	with[0].OutsideInterface, with[0].LocalAddress = "", ""
	without.VPNConnections = with
	if err := st.Promote(&without, time.Now(), "the test"); err != nil {
		t.Fatal(err)
	}
	kept("a first end", vpn(out1, addr, other, nil))
	refused("which then has its identity", vpn(out1, addr, "y.example.com", nil))
}

// F41 (D363): anchors and aliases do not get past the API server, nor does
// a configuration that has become too large.
func TestATextThatWritesOutToTooMuch(t *testing.T) {
	e := setup(t)
	st, asked := storeBackend(t, e, stored)
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	n := len(*asked)
	text := stored + "tags:\n  - {name: t0, color: red, comment: &c " + strings.Repeat("x", 100000) + "}\n" + strings.Repeat("  - {name: t, color: red, comment: *c}\n", 100)
	if code, out := e.call(webUID, "PUT", "/api/v1/config/candidate", tok, map[string]string{"text": text}); code != 200 || out["saved"] != false || !strings.Contains(fmt.Sprint(out["problems"]), "no anchors (&) and aliases (*)") {
		t.Errorf("%d %.300v", code, out)
	}
	for i := 0; i < 6; i++ {
		code, out := e.call(webUID, "PUT", fmt.Sprint("/api/v1/tags/t", i), tok, map[string]any{"name": fmt.Sprint("t", i), "color": "red", "comment": strings.Repeat("x", 900000)})
		if want := i < 4; code != 200 || out["saved"] != want {
			t.Errorf("%d: %d %.300v", i, code, out)
		}
	}
	for _, r := range (*asked)[n:] {
		if r.Op == control.OpLoad && (strings.Contains(r.Text, "&c") || len(r.Text) > config.MaxText) {
			t.Error("sent on to vgwd")
		}
	}
	c, _ := st.Candidate()
	c.Tags = append(c.Tags, config.Tag{Name: "x", Comment: strings.Repeat("x", config.MaxText)})
	if err := st.SetCandidate(c); err == nil {
		t.Error("the store took a configuration that is too large")
	}
}
