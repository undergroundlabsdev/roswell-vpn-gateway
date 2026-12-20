// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/radiusauth"
	"roswell-vpn-gateway/internal/tacacsauth"
)

// withServers is a gateway that asks a RADIUS server about rita and a
// TACACS+ server about tina; set is what the running configuration says.
func withServers(t *testing.T, set *control.AdminAuth) *env {
	e := setup(t)
	set.RADIUS = &control.RADIUSAuth{Enabled: true, Servers: []string{"10.1.1.1:1812"}, Secret: "shared", RoleAttribute: "filter-id", NoSecondFactor: true,
		Roles: []control.RADIUSRole{{Value: "vpn-admins", Role: accounts.RoleSuperuser}}}
	set.TACACS = &control.TACACSAuth{Enabled: true, Servers: []string{"10.1.1.2:49"}, Secret: "shared", Service: "shell", RoleAttribute: "priv-lvl", NoSecondFactor: true,
		Roles: []control.RADIUSRole{{Value: "15", Role: accounts.RoleSuperuser}}}
	e.s.RADIUS = func(_ radiusauth.Settings, name, password string) (radiusauth.Result, string, error) {
		if name == "rita" && password == dirPW {
			return radiusauth.Result{Server: "10.1.1.1:1812", FilterID: []string{"vpn-admins"}}, "", nil
		}
		return radiusauth.Result{}, "rejected", radiusauth.ErrCredentials
	}
	e.s.TACACS = func(_ tacacsauth.Settings, name, password, _ string) (tacacsauth.Result, string, error) {
		if name == "tina" && password == dirPW {
			return tacacsauth.Result{Server: "10.1.1.2:49", Authorized: true, Attributes: []string{"priv-lvl=15"}}, "", nil
		}
		return tacacsauth.Result{}, "rejected", tacacsauth.ErrCredentials
	}
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		b, _ := json.Marshal(set)
		return &control.Response{OK: true, Text: string(b)}, nil
	}
	return e
}

func (e *env) alive(tok string) bool {
	code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil)
	return code == 200
}

// F40 (D363): the sessions of RADIUS and TACACS+ admins end when their
// source is switched off, or gives another role for what the server said.
func TestRADIUSAndTACACSSessionsFollowTheSettings(t *testing.T) {
	for what, c := range map[string]struct {
		change     func(*control.AdminAuth)
		rita, tina bool
	}{
		"nothing changed":      {func(*control.AdminAuth) {}, true, true},
		"RADIUS off":           {func(a *control.AdminAuth) { a.RADIUS = nil }, false, true},
		"TACACS+ off":          {func(a *control.AdminAuth) { a.TACACS = nil }, true, false},
		"RADIUS maps nothing":  {func(a *control.AdminAuth) { a.RADIUS.Roles = nil }, false, true},
		"RADIUS gives less":    {func(a *control.AdminAuth) { a.RADIUS.Roles[0].Role = accounts.RoleReadOnly }, false, true},
		"TACACS+ maps another": {func(a *control.AdminAuth) { a.TACACS.Roles[0].Value = "7" }, true, false},
		"RADIUS reads another": {func(a *control.AdminAuth) { a.RADIUS.RoleAttribute = "class" }, false, true},
		"another value as well": {func(a *control.AdminAuth) {
			a.RADIUS.Roles = append(a.RADIUS.Roles, control.RADIUSRole{Value: "noc", Role: accounts.RoleOperator})
		}, true, true},
	} {
		set := &control.AdminAuth{}
		e := withServers(t, set)
		e.create("alice", accounts.RoleSuperuser)
		own, _ := e.loginFully("alice")
		toks := map[string]string{}
		for _, name := range []string{"rita", "tina"} {
			code, out := login(e, name, dirPW)
			if code != 200 || out["role"] != accounts.RoleSuperuser {
				t.Fatalf("%s: %d %v", name, code, out)
			}
			toks[name] = out["token"].(string)
		}
		c.change(set)
		e.s.Recheck()
		if got := e.alive(toks["rita"]); got != c.rita {
			t.Errorf("%s: rita's session lives: %v", what, got)
		}
		if got := e.alive(toks["tina"]); got != c.tina {
			t.Errorf("%s: tina's session lives: %v", what, got)
		}
		if !e.alive(own) {
			t.Errorf("%s: the session of the gateway's own account ended", what)
		}
	}
}

// F56 (D363): a directory that cannot be asked keeps its admins logged in
// for 30 minutes at most, and the log says both. The gateway's own accounts
// go on.
func TestADirectoryThatIsAwayKeepsNobodyForever(t *testing.T) {
	for what, away := range map[string]func(*env, *dir, bool){
		"directory": func(_ *env, d *dir, down bool) { d.down = down },
		"settings": func(e *env, _ *dir, down bool) {
			old := e.s.Backend
			e.s.Backend = func(r control.Request) (*control.Response, error) {
				if down {
					return nil, errors.New("vgwd does not answer")
				}
				return old(r)
			}
		},
	} {
		e, d := withDirectory(t, false)
		e.create("alice", accounts.RoleSuperuser)
		own, _ := e.loginFully("alice")
		_, out := login(e, "dora", dirPW)
		tok := out["token"].(string)
		var said bytes.Buffer
		was := log.Writer()
		log.SetOutput(&said)
		away(e, d, true)
		minutes := 0
		for ; minutes < 60 && e.alive(tok); minutes++ {
			e.now = e.now.Add(time.Minute)
			e.alive(own)
			e.s.Recheck()
		}
		log.SetOutput(was)
		if minutes != 30 {
			t.Errorf("%s away: the session ended after %d minutes, not 30", what, minutes)
		}
		if !e.alive(own) {
			t.Errorf("%s away: the session of the gateway's own account ended", what)
		}
		text := said.String()
		if n := strings.Count(text, "could not be asked whether dora is still an admin"); n != 1 {
			t.Errorf("%s away: said %d times in the log:\n%s", what, n, text)
		}
		if !strings.Contains(text, "audit: dora from the directory: logged out, the directory could not be asked for 30 minutes") {
			t.Errorf("%s away: the audit record does not say why dora was logged out:\n%s", what, text)
		}
	}
	// An answer in between starts it again.
	e, d := withDirectory(t, false)
	_, out := login(e, "dora", dirPW)
	tok := out["token"].(string)
	for minute := 1; minute <= 100; minute++ {
		e.now = e.now.Add(time.Minute)
		d.down = minute%25 != 0
		if e.s.Recheck(); !e.alive(tok) {
			t.Fatalf("logged out after %d minutes although the directory answered every 25", minute)
		}
	}
}

// A key of somebody whose source was switched off logs nobody in.
func TestSSHAsksWhetherTheSourceIsStillAsked(t *testing.T) {
	set := &control.AdminAuth{}
	e := withServers(t, set)
	for _, name := range []string{"rita", "tina"} {
		login(e, name, dirPW)
		e.local(200, map[string]string{"op": "key-add", "name": name, "key": laptopKey})
		if out := e.ssh(name, laptopKey); out["result"] != "ok" {
			t.Fatalf("%s: %v", name, out)
		}
	}
	set.RADIUS, set.TACACS = nil, nil
	for _, name := range []string{"rita", "tina"} {
		if out := e.ssh(name, laptopKey); out["result"] != "no" {
			t.Errorf("%s after the source was switched off: %v", name, out)
		}
	}
}
