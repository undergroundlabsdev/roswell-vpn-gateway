// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/totp"
)

// What was used here goes to the other member until it has it, and only
// what was used here; a member that does not know the message gets none
// (F32, D363).
func TestUsedCodesGoToTheOtherMemberOnce(t *testing.T) {
	here, there := newMember(t, `[]`, nil), newMember(t, `[]`, nil)
	here.a.d.accounts, there.a.d.accounts = here.a, there.a
	now := totp.Step(time.Now())
	wanted := func(m *member) string {
		t.Helper()
		var out []cluster.UsedCode
		if err := json.Unmarshal([]byte(m.a.d.cluster.askUsedCodesWanted(control.Request{}, nil).Text), &out); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(out)
	}
	say := func(m *member, used ...control.UsedCode) {
		m.said.UsedCodes = used
		m.report(t)
	}
	tell := func(f func(control.Request, *cluster.State) control.Response, v any) {
		t.Helper()
		b, _ := json.Marshal(v)
		if resp := f(control.Request{Text: string(b)}, nil); !resp.OK {
			t.Fatal(resp.Error)
		}
	}
	say(here, control.UsedCode{Name: "alice", Step: now}, control.UsedCode{Name: "old", Step: now - 100})
	if got := wanted(here); got != "[]" {
		t.Errorf("a member that has not said it takes used codes is sent %s", got)
	}
	here.a.d.cluster.seen.usedCodes, there.a.d.cluster.seen.usedCodes = true, true
	want := fmt.Sprintf("[{alice  %d}]", now)
	if got := wanted(here); got != want {
		t.Fatalf("%s, want %s", got, want)
	}
	// The other member does not answer: again, after a moment.
	tell(here.a.d.cluster.askUsedCodesSent, cluster.UsedCodesSent{})
	if got := wanted(here); got != "[]" {
		t.Errorf("a member that did not answer is asked at once again: %s", got)
	}
	here.a.used.wait = time.Time{}
	if got := wanted(here); got != want {
		t.Errorf("forgotten after a failure: %s", got)
	}
	used := []cluster.UsedCode{{Name: "alice", Step: now}}
	tell(here.a.d.cluster.askUsedCodesSent, cluster.UsedCodesSent{OK: true, Used: used})
	say(here, control.UsedCode{Name: "alice", Step: now})
	if got := wanted(here); got != "[]" {
		t.Errorf("sent twice: %s", got)
	}
	// On the other member the API server hears of it, and it does not come
	// back from there.
	tell(there.a.d.cluster.askUsedCodesIn, append(used, cluster.UsedCode{Name: "bob", Step: now + 100000}))
	if resp := there.a.fromAPI(control.Request{Sub: control.UsedCodes}); resp.Text != fmt.Sprintf(`[{"name":"alice","step":%d}]`, now) {
		t.Errorf("the API server is told %s", resp.Text)
	}
	say(there, control.UsedCode{Name: "alice", Step: now})
	if got := wanted(there); got != "[]" {
		t.Errorf("sent back: %s", got)
	}
	// The next login there goes the other way.
	say(there, control.UsedCode{Name: "alice", Step: now + 1})
	if got := wanted(there); got != fmt.Sprintf("[{alice  %d}]", now+1) {
		t.Errorf("a later code used there: %s", got)
	}
	// The name an admin of a directory logged in with goes the same way,
	// beside the code (D364).
	say(here, control.UsedCode{Name: "dora", Step: now}, control.UsedCode{Name: "dora", As: "dorothy", Step: now})
	if got := wanted(here); got != fmt.Sprintf("[{dora  %d} {dora dorothy %d}]", now, now) {
		t.Errorf("a name: %s", got)
	}
	tell(there.a.d.cluster.askUsedCodesIn, []cluster.UsedCode{{Name: "dora", As: "dorothy", Step: now}})
	if resp := there.a.fromAPI(control.Request{Sub: control.UsedCodes}); !strings.Contains(resp.Text, fmt.Sprintf(`{"name":"dora","as":"dorothy","step":%d}`, now)) {
		t.Errorf("the API server is told %s", resp.Text)
	}
	// It stays bounded.
	for i := 0; i < 3*cluster.MaxUsedCodes; i++ {
		tell(there.a.d.cluster.askUsedCodesIn, []cluster.UsedCode{{Name: fmt.Sprint("x", i), Step: now}})
	}
	if n := len(there.a.used.told); n > cluster.MaxUsedCodes {
		t.Errorf("%d kept", n)
	}
}
