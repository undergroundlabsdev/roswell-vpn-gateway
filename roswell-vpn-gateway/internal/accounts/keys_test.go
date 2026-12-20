// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package accounts

import (
	"bytes"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/sshkey"
)

// Public keys made for these tests; their private keys were thrown away.
const (
	laptop = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop"
	desk   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJec= bob ecdsa"
	tower  = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC/6mx9NdGANfb80PLzwxcfpi2Yxu57GGUY6hORSEf151+DS6bZLfWpBszueReUWtMt8VKxANAdKIWka6RukKat2QKazCBXaOesZP0fuEIdFwN00Zd65bpF86TBIXFH1Ead7JzfCbx6Dm/xUhDEGXUSkC71rjzs4H411MVf1qlPhI31xd0zaVhUmoGrcpFJFZU/UuwtIsbt53LJUr6oYmlPY9C0lMcPihX/csMADXbPHM07a5quPP2PM4wQVzEaJGcnQ4fi5aO/RiWQnANyO70eVGH8EL+SVavyIhIg+addsVPIUiUPHQSb8ICDUg0nEBBL4BlwX5t9xmEYaKlrto91Fq+MkaysTXrV2c36QnQZjn9nIHFDM0bQ1fCvtZr9bwMrcR6BEELnVLhGPneFZ921RlMF0SGkmsalHyz0NDlB9oe3pYThVELlNbIKuM28k9Kb1TrLJskbk6WrN91372/rL6K2HJlWuNQG0XtTRiADvP8O1Pj9+iPcD3e4+IuM8VU= rsa3072"
)

func key(t *testing.T, text string) sshkey.Key {
	t.Helper()
	k, err := sshkey.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// with is a store with these superusers, made at the same second on every
// member, as the first of a cluster would hand them over.
func with(t *testing.T, names ...string) *Store {
	t.Helper()
	s := openAt(t, filepath.Join(t.TempDir(), "a.db"))
	at := time.Unix(1700000000, 0)
	s.Now = func() time.Time { return at }
	for _, n := range names {
		if err := s.Create(n, RoleSuperuser, "a-password-of-"+n); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// names lists an account's keys by their comments.
func names(t *testing.T, s *Store, account string) string {
	t.Helper()
	ks, err := s.Keys(account)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, k := range ks {
		out = append(out, k.Comment)
	}
	return strings.Join(out, ",")
}

func TestTheKeysOfAnAccount(t *testing.T) {
	s := with(t, "alice", "bob")
	if err := s.Create("adam", RoleAdmin, "a-password-of-adam"); err != nil {
		t.Fatal(err)
	}
	if err := s.AddKey("alice", key(t, laptop)); err != nil {
		t.Fatal(err)
	}
	if err := s.AddKey("alice", key(t, desk)); err != nil {
		t.Fatal(err)
	}
	if err := s.AddKey("alice", key(t, laptop+" under another name")); !errors.Is(err, ErrKeyHad) {
		t.Errorf("the same key twice: %v", err)
	}
	if err := s.AddKey("adam", key(t, tower)); !errors.Is(err, ErrKeyRole) {
		t.Errorf("a key for an admin: %v", err)
	}
	if err := s.AddKey("nobody", key(t, tower)); !errors.Is(err, ErrNotFound) {
		t.Errorf("a key for nobody: %v", err)
	}
	if got := names(t, s, "alice"); !strings.Contains(got, "alice@laptop") || !strings.Contains(got, "bob ecdsa") {
		t.Errorf("alice has %s", got)
	}
	if _, err := s.DeleteKey("bob", key(t, laptop).Fingerprint()); !errors.Is(err, ErrNoKey) {
		t.Errorf("another account's key: %v", err)
	}
	if k, err := s.DeleteKey("alice", key(t, desk).Fingerprint()); err != nil || k.Comment != "bob ecdsa" {
		t.Errorf("%+v %v", k, err)
	}
	if got := names(t, s, "alice"); got != "alice@laptop" {
		t.Errorf("alice has %s", got)
	}
}

// An account that is deleted, or is no superuser any more, has no keys,
// and does not get them back with its name or role (F53, D362).
func TestKeysGoWithTheAccountAndTheRole(t *testing.T) {
	for what, do := range map[string]func(s *Store) error{
		"deleted": func(s *Store) error { return s.Delete("alice") },
		"demoted": func(s *Store) error { return s.SetRole("alice", RoleAdmin) },
		"by the other member": func(s *Store) error {
			o := with(t, "bob")
			b, _, err := o.Export()
			if err == nil {
				_, err = s.Import(b)
			}
			return err
		},
		"demoted by the other member, on 1.11": func(s *Store) error {
			b, _, err := s.Export()
			if err == nil {
				_, err = s.Import(bytes.Replace(b, []byte(`"role":"superuser"`), []byte(`"role":"admin"`), 1))
			}
			return err
		},
		"made anew by the other member": func(s *Store) error {
			b, _, err := s.Export()
			if err == nil {
				_, err = s.Import(bytes.Replace(b, []byte(`"created":1700000000`), []byte(`"created":1700009999`), 1))
			}
			return err
		},
	} {
		s := with(t, "alice", "bob")
		if err := s.AddKey("alice", key(t, laptop)); err != nil {
			t.Fatal(err)
		}
		if err := do(s); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if got := names(t, s, "alice"); got != "" {
			t.Errorf("%s: the keys stayed: %s", what, got)
		}
		if err := s.Create("alice", RoleSuperuser, "a-password-of-alice"); err != nil && !errors.Is(err, ErrExists) {
			t.Fatal(err)
		}
		if err := s.SetRole("alice", RoleSuperuser); err != nil {
			t.Fatal(err)
		}
		if got := names(t, s, "alice"); got != "" {
			t.Errorf("%s: the keys came back: %s", what, got)
		}
	}
	// A directory that gives another role.
	s := with(t, "bob")
	if _, err := s.External("dora", RoleSuperuser, SourceLDAP); err != nil {
		t.Fatal(err)
	}
	if err := s.AddKey("dora", key(t, laptop)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.External("dora", RoleOperator, SourceLDAP); err != nil {
		t.Fatal(err)
	}
	if got := names(t, s, "dora"); got != "" {
		t.Errorf("demoted by the directory: %s", got)
	}
}

// A member of a cluster on 1.11 refuses accounts with a field it does not
// know. What is sent to it is what it has always been, whatever keys there
// are, and what it sends leaves the keys here alone (D362).
func TestAMemberOfBeforeTakesTheAccounts(t *testing.T) {
	s := with(t, "alice", "bob")
	before, _, err := s.Export()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AddKey("alice", key(t, laptop)); err != nil {
		t.Fatal(err)
	}
	after, _, err := s.Export()
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the accounts changed with a key:\n%s\n%s %v", before, after, err)
	}
	// The record of 1.11.3, read as it reads it.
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
	dec := json.NewDecoder(bytes.NewReader(after))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&old); err != nil || len(old) != 2 {
		t.Fatalf("1.11.3 refuses them: %v", err)
	}
	// It changes bob and sends the accounts back.
	changed := bytes.Replace(after, []byte(`"created":1700000000}]`), []byte(`"created":1700000000,"theme":"dusk"}]`), 1)
	if _, err := s.Import(changed); err != nil || s.Theme("bob") != "dusk" {
		t.Fatalf("%v, theme %q", err, s.Theme("bob"))
	}
	if got := names(t, s, "alice"); got != "alice@laptop" {
		t.Errorf("after the accounts of the other member: %s", got)
	}
}

// Between two members that know the keys they travel with the accounts.
func TestKeysTravelWithTheAccounts(t *testing.T) {
	a, b := with(t, "alice", "bob"), with(t, "gone")
	if err := b.AddKey("gone", key(t, tower)); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{laptop, desk} {
		if err := a.AddKey("alice", key(t, k)); err != nil {
			t.Fatal(err)
		}
	}
	send := func(from, to *Store, merge bool) {
		t.Helper()
		data, _, err := from.Export()
		if err != nil {
			t.Fatal(err)
		}
		keys, err := from.ExportKeys()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := to.ImportWithKeys(data, keys, merge); err != nil {
			t.Fatal(err)
		}
	}
	same := func(want bool) {
		t.Helper()
		x, _ := a.ExportKeys()
		y, _ := b.ExportKeys()
		if bytes.Equal(x, y) != want {
			t.Errorf("the same: want %v\n%s\n%s", want, x, y)
		}
	}
	send(a, b, false)
	same(true)
	if got := names(t, b, "gone"); got != "" {
		t.Errorf("a key of an account that is gone: %s", got)
	}
	// A key removed on one is removed on the other.
	if _, err := b.DeleteKey("alice", key(t, desk).Fingerprint()); err != nil {
		t.Fatal(err)
	}
	send(b, a, false)
	same(true)
	if got := names(t, a, "alice"); got != "alice@laptop" {
		t.Errorf("%s", got)
	}
	// Merged: what either has.
	if err := a.AddKey("bob", key(t, tower)); err != nil {
		t.Fatal(err)
	}
	if err := b.AddKey("alice", key(t, desk)); err != nil {
		t.Fatal(err)
	}
	send(a, b, true)
	same(false)
	send(b, a, false)
	same(true)
	if names(t, a, "bob") != "rsa3072" || !strings.Contains(names(t, a, "alice"), "bob ecdsa") {
		t.Errorf("after the merge: alice %s, bob %s", names(t, a, "alice"), names(t, a, "bob"))
	}
}

// Put together, the keys of two members are the same on both, whichever
// does it first, or both at once (D364): what one of them removed is gone,
// unless it was added again later, and the rest is there.
func TestKeysPutTogether(t *testing.T) {
	made := func(days int, s *Store) {
		s.Now = func() time.Time { return time.Unix(1700000000+int64(days)*86400, 0) }
	}
	a, b := with(t, "alice"), with(t, "alice")
	data, _, _ := a.Export()
	if _, err := b.Import(data); err != nil {
		t.Fatal(err)
	}
	add := func(s *Store, day int, text string) {
		t.Helper()
		made(day, s)
		if err := s.AddKey("alice", key(t, text)); err != nil {
			t.Fatal(err)
		}
	}
	drop := func(s *Store, day int, text string) {
		t.Helper()
		made(day, s)
		if _, err := s.DeleteKey("alice", key(t, text).Fingerprint()); err != nil {
			t.Fatal(err)
		}
	}
	add(a, 1, laptop+" of old")
	add(b, 2, laptop)
	add(a, 1, desk)
	add(b, 1, desk)
	drop(b, 3, desk)
	add(a, 1, tower)
	drop(a, 2, tower)
	add(b, 5, tower)
	ka, _ := a.ExportKeys()
	kb, _ := b.ExportKeys()
	for i := 0; i < 2; i++ { // again changes nothing
		if _, err := a.ImportWithKeys(data, kb, true); err != nil {
			t.Fatal(err)
		}
		if _, err := b.ImportWithKeys(data, ka, true); err != nil {
			t.Fatal(err)
		}
		x, _ := a.ExportKeys()
		y, _ := b.ExportKeys()
		if !bytes.Equal(x, y) || names(t, a, "alice") != "alice@laptop,rsa3072" {
			t.Fatalf("a has %s, b has %s", x, y)
		}
	}
	// A key that was removed can be added again, whatever the clock says.
	add(a, 0, desk)
	if got := names(t, a, "alice"); !strings.Contains(got, "bob ecdsa") {
		t.Errorf("added again: %s", got)
	}
	// What was removed is remembered up to a number.
	made(6, a)
	for i := 0; i < maxRemoved+30; i++ {
		if _, err := a.db.Exec(`INSERT INTO ssh_keys (name, key, comment, added, removed, born) VALUES ('alice', ?, '', 1, ?, 1700000000)`, i, i+2); err != nil {
			t.Fatal(err)
		}
	}
	drop(a, 7, desk)
	var n int
	if err := a.db.QueryRow(`SELECT COUNT(*) FROM ssh_keys WHERE added<=removed`).Scan(&n); err != nil || n != maxRemoved || names(t, a, "alice") != "alice@laptop,rsa3072" {
		t.Errorf("%d removed keys remembered, %v; left: %s", n, err, names(t, a, "alice"))
	}
}

// Accounts are not taken in place of others than they were meant for: a key
// added at that moment would be gone (D364).
func TestAccountsThatChangedMeanwhile(t *testing.T) {
	s := with(t, "alice")
	data, _, _ := s.Export()
	keys, _ := s.ExportKeys()
	in := Incoming{Data: data, Keys: []byte("[]"), OverData: data, OverKeys: keys}
	if err := s.AddKey("alice", key(t, laptop)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Take(in); !errors.Is(err, ErrChanged) || names(t, s, "alice") != "alice@laptop" {
		t.Errorf("%v, left: %s", err, names(t, s, "alice"))
	}
	in.OverKeys, _ = s.ExportKeys()
	if _, err := s.Take(in); err != nil || names(t, s, "alice") != "" {
		t.Errorf("%v, left: %s", err, names(t, s, "alice"))
	}
}

// What comes from another member is checked like what comes from a person.
func TestKeysFromOutsideAreChecked(t *testing.T) {
	s := with(t, "alice")
	if err := s.AddKey("alice", key(t, laptop)); err != nil {
		t.Fatal(err)
	}
	data, _, _ := s.Export()
	for what, keys := range map[string]string{
		"no JSON":          "x",
		"options":          `[{"name":"alice","key":"command=\"/bin/sh\" ` + desk + `","added":1}]`,
		"two lines":        `[{"name":"alice","key":"` + key(t, desk).Text() + `\nssh-ed25519 AAAA","added":1}]`,
		"a comment inside": `[{"name":"alice","key":"` + desk + `","added":1}]`,
		"a wild comment":   `[{"name":"alice","key":"` + key(t, desk).Text() + `","comment":"a\nb","added":1}]`,
		"nobody's":         `[{"name":"mallory","key":"` + key(t, desk).Text() + `","added":1}]`,
		"twice":            `[{"name":"alice","key":"` + key(t, desk).Text() + `","added":1},{"name":"alice","key":"` + key(t, desk).Text() + `","added":2}]`,
	} {
		if _, err := s.ImportWithKeys(data, []byte(keys), false); err == nil {
			t.Errorf("%s: taken", what)
		}
	}
	if got := names(t, s, "alice"); got != "alice@laptop" {
		t.Errorf("a refused set changed the keys: %s", got)
	}
}
