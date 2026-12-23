// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/cfgstore"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// F50 (D363): what replaces the candidate is refused when somebody else
// changed it since the page was made, or anybody since it was read; one
// admin's own changes are no reason against a page of theirs.
func TestAnOutdatedChangeIsRefused(t *testing.T) {
	dir := t.TempDir()
	store, err := cfgstore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{lx: &platform.Linux{StateDir: dir}, store: store}
	st := &localstate.State{}
	first := store.CandidateRevision()
	if err := store.PutCandidate(config.New(), "alice", false); err != nil {
		t.Fatal(err)
	}
	now := store.CandidateRevision()
	for what, c := range map[string]struct {
		req  control.Request
		want string // in the refusal; "" for none
	}{
		"says nothing":                         {control.Request{By: "bob"}, ""},
		"made from this one":                   {control.Request{By: "bob", Base: now, Seen: now}, ""},
		"an older page, changed by itself":     {control.Request{By: "alice", Base: now, Seen: first}, ""},
		"an older page, changed by another":    {control.Request{By: "bob", Base: now, Seen: first}, "somebody else changed the configuration meanwhile (alice)"},
		"read before another's change":         {control.Request{By: "bob", Base: first}, "somebody else changed the configuration meanwhile (alice)"},
		"read before a change of one's own":    {control.Request{By: "alice", Base: first}, "in a different window or at the same time"},
		"root's, read before another's change": {control.Request{Root: true, By: "gf", Base: first}, "(alice)"},
	} {
		resp, old := d.outdated(c.req)
		if old != (c.want != "") || old && (!strings.Contains(resp.Error, c.want) || !resp.Changed || resp.CandidateRevision != now) {
			t.Errorf("%s: refused %v: %+v", what, old, resp)
		}
	}
	// On every way to replace it.
	late := control.Request{By: "bob", Seen: first, Text: "schema_version: 1\n", Name: "20060102T150405.000000000Z"}
	for what, op := range map[string]func(*daemon, control.Request, *localstate.State) control.Response{
		"load": (*daemon).opLoad, "load revision": (*daemon).opLoadRevision, "discard": (*daemon).opDiscard} {
		if resp := op(d, late, st); !resp.Changed || resp.OK {
			t.Errorf("%s: %+v", what, resp)
		}
	}
	if store.CandidateRevision() != now {
		t.Error("a refused change was made")
	}
	// And a role below superuser changes no superuser's part here either.
	if resp := d.opLoad(control.Request{By: "adam", Role: "admin", Text: "schema_version: 1\nlogin_notice: hello\n"}, st); resp.OK || !strings.Contains(resp.Error, "only a superuser can change the login notice") {
		t.Errorf("an admin's text with a superuser's part: %+v", resp)
	}
}
