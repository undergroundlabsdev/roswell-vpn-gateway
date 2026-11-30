// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import "testing"

// A gateway's name and identity reach the logs and the other member: a
// name that is not a host name, or an identity that is not a UUID, is
// refused (S2, D296).
func TestMemberNamesAreHostNames(t *testing.T) {
	const ok = "cf61d42d-5d44-4c47-9bd8-63845817669d"
	for _, c := range []struct {
		uuid, name string
		want       bool
	}{
		{ok, "roswell-gw1", true},
		{ok, "gw1.example.net", true},
		{ok, "", true},
		{ok, "gw1\nINJECTED {", false},
		{ok, "gw 1", false},
		{ok, "-gw1", false},
		{"not-a-uuid", "gw1", false},
		{ok + "\n", "gw1", false},
	} {
		s := &Shared{SchemaVersion: SharedVersion, Gateways: []Gateway{{UUID: c.uuid, Name: c.name}}}
		ps := s.misplaced()
		if got := len(ps) == 0; got != c.want {
			t.Errorf("uuid %q, name %q: accepted %v, want %v (%v)", c.uuid, c.name, got, c.want, ps)
		}
	}
}
