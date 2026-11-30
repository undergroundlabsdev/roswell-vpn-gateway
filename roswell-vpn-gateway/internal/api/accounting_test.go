// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/tacacsauth"
)

// recorder keeps the accounting records that were sent.
type recorder struct {
	mu   sync.Mutex
	recs []tacacsauth.Record
}

func (r *recorder) send(s tacacsauth.Settings, rec tacacsauth.Record) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recs = append(r.recs, rec)
	return "10.1.1.2:49", nil
}

// wait returns the records once there are n of them.
func (r *recorder) wait(t *testing.T, n int) []tacacsauth.Record {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		r.mu.Lock()
		got := append([]tacacsauth.Record(nil), r.recs...)
		r.mu.Unlock()
		if len(got) >= n {
			return got
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t.Fatalf("%d records, not %d: %+v", len(r.recs), n, r.recs)
	return nil
}

func arg(rec tacacsauth.Record, name string) string {
	for _, a := range rec.Args {
		if v, ok := strings.CutPrefix(a, name+"="); ok {
			return v
		}
	}
	return ""
}

// With accounting on, a local admin's complete login, commit and logout
// are each told to the TACACS+ server (D299); a login that has not given
// its second factor yet is not.
func TestAccountingOfLoginCommitAndLogout(t *testing.T) {
	e := setup(t)
	rec := &recorder{}
	e.s.Accounting = rec.send
	on := true
	e.s.Backend = func(r control.Request) (*control.Response, error) {
		switch r.Op {
		case control.OpAdminAuth:
			b, _ := json.Marshal(control.AdminAuth{TACACS: &control.TACACSAuth{Enabled: true, Servers: []string{"10.1.1.2:49"}, Secret: "shared",
				Service: "shell", RoleAttribute: "priv-lvl", Accounting: on}})
			return &control.Response{OK: true, Text: string(b)}, nil
		case control.OpCommit:
			return &control.Response{OK: true, Report: []string{"done"}}, nil
		}
		return &control.Response{OK: true}, nil
	}
	e.create("alice", accounts.RoleAdmin)
	tok, _ := e.loginFully("alice")
	start := rec.wait(t, 1)[0]
	if !start.Start || start.User != "alice" || arg(start, "task_id") == "" || arg(start, "service") != "shell" || arg(start, "start_time") != "1700000000" {
		t.Fatalf("start: %+v", start)
	}
	if code, _ := e.call(webUID, "POST", "/api/v1/config/commit", tok, nil); code != 200 {
		t.Fatalf("commit: %d", code)
	}
	cmd := rec.wait(t, 2)[1]
	if cmd.Start || cmd.User != "alice" || arg(cmd, "cmd") != "commit" {
		t.Fatalf("commit: %+v", cmd)
	}
	// A validation changes nothing: not accounted for.
	e.call(webUID, "POST", "/api/v1/config/validate", tok, nil)
	e.now = e.now.Add(90 * time.Second)
	if code, _ := e.call(webUID, "POST", "/api/v1/logout", tok, nil); code != http.StatusOK {
		t.Fatalf("logout: %d", code)
	}
	recs := rec.wait(t, 3)
	stop := recs[2]
	if stop.Start || arg(stop, "task_id") != arg(start, "task_id") || arg(stop, "elapsed_time") != "90" || arg(stop, "cmd") != "" {
		t.Fatalf("stop: %+v", stop)
	}
	if len(recs) != 3 {
		t.Fatalf("validation was accounted for: %+v", recs)
	}
	// A session that runs out is accounted for as well, when it is seen.
	tok, _ = e.loginFully2(e)
	rec.wait(t, 4)
	e.now = e.now.Add(IdleTimeout + time.Minute)
	if code, _ := e.call(webUID, "GET", "/api/v1/session", tok, nil); code != http.StatusUnauthorized {
		t.Fatalf("an idle session: %d", code)
	}
	if r := rec.wait(t, 5)[4]; r.Start || r.User != "bob" {
		t.Fatalf("the end of an idle session: %+v", r)
	}
	// Accounting off: nothing is sent.
	on = false
	e.create("carol", accounts.RoleAdmin)
	e.loginFully("carol")
	time.Sleep(50 * time.Millisecond)
	if n := len(rec.wait(t, 5)); n != 5 {
		t.Fatalf("sent with accounting off: %d records", n)
	}
}
