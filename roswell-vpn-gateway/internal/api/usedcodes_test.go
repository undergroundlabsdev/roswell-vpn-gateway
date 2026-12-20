// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/totp"
)

// F32 (D363): a code that logged somebody in on one member of a cluster is
// good for nothing on the other, the code that set the second factor up
// too; the next code is. Without the other member a login works as ever.
func TestACodeIsUsedOnBothMembers(t *testing.T) {
	a, b := setup(t), setup(t)
	a.create("alice", accounts.RoleSuperuser)
	// vgwd and the cluster channel, as the two API servers see them: wire
	// is what was said on gateway 1.
	var wire []control.UsedCode
	var down error
	for _, e := range []*env{a, b} {
		e.s.Backend = func(r control.Request) (*control.Response, error) {
			if r.Op != control.OpAccounts {
				return &control.Response{OK: true}, nil
			}
			if down != nil {
				return nil, down
			}
			if r.Sub == control.UsedCodes {
				text, _ := json.Marshal(wire)
				return &control.Response{OK: true, Text: string(text)}, nil
			}
			var rep control.AccountsReport
			if err := json.Unmarshal([]byte(r.Text), &rep); err != nil {
				t.Fatal(err)
			}
			if e == a {
				wire = rep.UsedCodes
			}
			text, _ := json.Marshal(control.AccountsReply{Clustered: true})
			return &control.Response{OK: true, Text: string(text)}, nil
		}
	}
	sync := func() {
		t.Helper()
		for _, e := range []*env{a, b} {
			if _, err := e.s.AccountsSync(); err != nil {
				t.Fatal(err)
			}
		}
	}
	sync()
	// code logs alice in on a member with the code of now, if it is taken.
	code := func(e *env, secret []byte) bool {
		t.Helper()
		st, out := login(e, "alice", pw)
		if st != 200 || out["next"] != "code" {
			t.Fatalf("%d %v", st, out)
		}
		st, _ = e.call(webUID, "POST", "/api/v1/login/code", out["token"].(string), map[string]string{"code": totp.Code(secret, totp.Step(e.now))})
		return st == 200
	}
	// The code that set it up, used on gateway 1; its accounts then come to
	// gateway 2, and what was used there is asked for before a code is
	// checked, not at the next round.
	_, secret := a.loginFully("alice")
	sync()
	data, _, err := a.s.Accounts.Export()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.s.Accounts.Import(data); err != nil {
		t.Fatal(err)
	}
	if code(b, secret) {
		t.Error("the code that set the second factor up on gateway 1 logged in on gateway 2")
	}
	a.now, b.now = a.now.Add(2*totp.Period), b.now.Add(2*totp.Period)
	if !code(a, secret) {
		t.Fatal("login on gateway 1")
	}
	sync()
	if code(b, secret) {
		t.Error("a code used on gateway 1 logged in on gateway 2")
	}
	a.now, b.now = a.now.Add(totp.Period), b.now.Add(totp.Period)
	if !code(b, secret) {
		t.Error("the next code does not log in on gateway 2")
	}
	// Only forward: what is older changes nothing, and what is far ahead
	// does not keep anybody out.
	wire = []control.UsedCode{{Name: "alice", Step: totp.Step(b.now) + 1000}, {Name: "nobody", Step: totp.Step(b.now)}}
	a.now, b.now = a.now.Add(2*totp.Period), b.now.Add(2*totp.Period)
	if !code(b, secret) {
		t.Error("a step far ahead kept alice out")
	}
	wire = []control.UsedCode{{Name: "alice", Step: 1}}
	if code(b, secret) {
		t.Error("an older step made the last code good again")
	}
	// Nobody to ask: the login goes on.
	down = errors.New("vgwd does not answer")
	a.now, b.now = a.now.Add(2*totp.Period), b.now.Add(2*totp.Period)
	if !code(b, secret) {
		t.Error("no login without an answer")
	}
	defer func(d time.Duration) { usedWait = d }(usedWait)
	usedWait = 10 * time.Millisecond
	was := b.s.Backend
	b.s.Backend = func(r control.Request) (*control.Response, error) {
		if r.Sub == control.UsedCodes {
			time.Sleep(time.Second)
		}
		return was(r)
	}
	a.now, b.now = a.now.Add(2*totp.Period), b.now.Add(2*totp.Period)
	began := time.Now()
	if !code(b, secret) || time.Since(began) > 500*time.Millisecond {
		t.Errorf("a login waited %v for an answer", time.Since(began))
	}
}
