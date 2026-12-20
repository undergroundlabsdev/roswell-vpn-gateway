// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// What an account is bound to goes to the other member in the fields the
// accounts of 1.11 have, which refuses any other, and comes back from it
// in the same bytes; both members binding the same admin by themselves
// write the same, so that they stay in step.
func TestTheBindingGoesToTheOtherMember(t *testing.T) {
	a, _, _ := open(t)
	if err := a.Create("alice", RoleSuperuser, pw); err != nil {
		t.Fatal(err)
	}
	if _, err := a.External("dora", RoleSuperuser, SourceLDAP); err != nil {
		t.Fatal(err)
	}
	b, _, _ := open(t)
	send := func(from, to *Store) []string {
		t.Helper()
		data, _, err := from.Export()
		if err != nil {
			t.Fatal(err)
		}
		// The record of 1.11.2.
		var old []struct {
			Name       string `json:"name"`
			Role       string `json:"role"`
			Salt       []byte `json:"salt"`
			Hash       []byte `json:"hash"`
			Iterations int    `json:"iterations"`
			Secret     []byte `json:"totp_secret,omitempty"`
			TOTPOK     bool   `json:"totp_ok,omitempty"`
			Created    int64  `json:"created"`
			Theme      string `json:"theme,omitempty"`
			MustChange bool   `json:"must_change,omitempty"`
			Source     string `json:"source,omitempty"`
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&old); err != nil {
			t.Fatalf("a member on 1.11 refuses the accounts: %v", err)
		}
		for _, r := range old {
			if len(r.Salt) != saltBytes || len(r.Hash) != keyBytes || r.Iterations < 1 || r.Iterations > maxIter {
				t.Fatalf("a member on 1.11 refuses %s", r.Name)
			}
		}
		changed, err := to.Import(data)
		if err != nil {
			t.Fatal(err)
		}
		if back, _, _ := to.Export(); !bytes.Equal(back, data) {
			t.Fatal("the accounts stored are not the ones that were sent")
		}
		return changed
	}
	send(a, b)
	id := Identity{ID: "entryUUID=1", DN: "UID=dora, dc=lab"}
	for _, s := range []*Store{a, b} {
		if s.KnownAs(id) != "" || !s.Is("dora", id) {
			t.Error("bound before its login")
		}
		if err := s.Bind("dora", id); err != nil {
			t.Fatal(err)
		}
	}
	x, _, _ := a.Export()
	if y, _, _ := b.Export(); !bytes.Equal(x, y) {
		t.Error("two members that bound the same admin hold different accounts")
	}
	// Bound on one member alone: the other learns it, and nobody is logged
	// out for it.
	if err := a.Bind("dora", Identity{ID: "entryUUID=1", DN: "uid=dora,ou=moved,dc=lab"}); err != nil {
		t.Fatal(err)
	}
	if changed := send(a, b); len(changed) != 0 {
		t.Errorf("changed: %v", changed)
	}
	if b.KnownAs(Identity{DN: "uid=dora,ou=moved,dc=lab"}) != "dora" || b.KnownAs(Identity{ID: "entryUUID=2", DN: "uid=dora,ou=moved,dc=lab"}) != "" {
		t.Error("the other member does not know the admin by the binding")
	}
	if b.KnownAs(Identity{}) != "" {
		t.Error("no identity is somebody's")
	}
	// No password ever fits a bound account, and an account of the
	// gateway's own is not bound.
	if _, err := b.CheckPasswordOf("dora", pw, here); !errors.Is(err, ErrLogin) {
		t.Error(err)
	}
	if err := a.Bind("alice", id); err == nil {
		t.Error("an account of the gateway's own was bound")
	}
	if _, err := a.CheckPasswordOf("alice", pw, here); err != nil {
		t.Errorf("alice: %v", err)
	}
	// The directory shows the unique ID no longer: what is known of it stays.
	if err := a.Bind("dora", Identity{DN: "uid=dora,dc=lab"}); err != nil || a.KnownAs(Identity{ID: "entryUUID=1"}) != "dora" {
		t.Errorf("the unique ID was forgotten (%v)", err)
	}
	if err := a.ResetMFA("dora"); err != nil || a.KnownAs(id) != "" {
		t.Errorf("still bound after a reset (%v)", err)
	}
	if err := a.ResetMFA("alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.CheckPasswordOf("alice", pw, here); err != nil {
		t.Errorf("a reset of the second factor changed the password: %v", err)
	}
}

func TestAllow(t *testing.T) {
	s, _, _ := open(t)
	if _, err := s.External("rita", RoleAdmin, SourceRADIUS); err != nil {
		t.Fatal(err)
	}
	var alias *ErrAlias
	if _, err := s.AccountFor("rita@lab.test", Identity{}, true); !errors.As(err, &alias) || alias.Known != "rita" {
		t.Errorf("%v", err)
	}
	if n, err := s.AccountFor("rita@lab.test", Identity{}, false); err != nil || n != "rita@lab.test" {
		t.Errorf("without a second factor: %s %v", n, err)
	}
	if err := s.Allow("Rita@lab.test", SourceRADIUS); err != nil {
		t.Fatal(err)
	}
	if n, err := s.AccountFor("rita@lab.test", Identity{}, true); err != nil || n != "rita@lab.test" {
		t.Errorf("allowed: %s %v", n, err)
	}
	if err := s.Allow("rita", SourceRADIUS); !errors.Is(err, ErrExists) {
		t.Errorf("%v", err)
	}
	if err := s.Allow("no name)", SourceRADIUS); err == nil {
		t.Error("a name that is none was allowed")
	}
	// The directory tells its entries apart; what RADIUS knows by the same
	// name may be the same person.
	if _, err := s.AccountFor("rita@corp", Identity{DN: "cn=rita"}, true); !errors.As(err, &alias) {
		t.Errorf("%v", err)
	}
}
