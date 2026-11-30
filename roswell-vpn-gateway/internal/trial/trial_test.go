// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package trial

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
)

func cfg(nets ...string) *config.Config {
	c := config.New()
	c.Management.AdminNetworks = nets
	return c
}

func TestNeeded(t *testing.T) {
	for _, tc := range []struct {
		from, to []string
		want     bool
	}{
		{nil, nil, false},
		{nil, []string{"10.0.0.0/8"}, true},
		{[]string{"10.0.0.0/8"}, []string{"10.0.0.0/8"}, false},
		{[]string{"10.0.0.0/8", "192.0.2.0/24"}, []string{"192.0.2.0/24", "10.0.0.0/8"}, false}, // order alone is no change
		{[]string{"10.0.0.0/8"}, []string{"10.1.0.0/16"}, true},
		{[]string{"10.0.0.0/8"}, nil, false}, // open to every address: nobody is locked out
	} {
		if got := Needed(cfg(tc.from...), cfg(tc.to...)); got != tc.want {
			t.Errorf("%v -> %v: needed %v, want %v", tc.from, tc.to, got, tc.want)
		}
	}
}

func TestMarker(t *testing.T) {
	dir := t.TempDir()
	if m, err := Pending(dir); m != nil || err != nil {
		t.Fatalf("no marker: %v %v", m, err)
	}
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	if err := Arm(dir, Marker{Deadline: now.Add(Timeout), Since: now, Previous: "schema_version: 1\n"}); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(filepath.Join(dir, FileName))
	if st.Mode().Perm() != 0o600 {
		t.Errorf("the marker holds keys and is readable by others: %v", st.Mode())
	}
	m, err := Pending(dir)
	if err != nil || m == nil || !m.Deadline.Equal(now.Add(Timeout)) || m.Previous == "" {
		t.Fatalf("marker read back: %+v %v", m, err)
	}
	// A connection that was open at the commit proves nothing.
	if m.Fresh(now) || m.Fresh(now.Add(-time.Second)) || !m.Fresh(now.Add(time.Millisecond)) {
		t.Error("which connections count as new is wrong")
	}
	if err := Clear(dir); err != nil {
		t.Fatal(err)
	}
	if err := Clear(dir); err != nil {
		t.Fatal("clearing twice must not fail:", err)
	}
	// A marker that cannot be read is an error, never "no marker".
	_ = os.WriteFile(filepath.Join(dir, FileName), []byte("{"), 0o600)
	if m, err := Pending(dir); err == nil {
		t.Errorf("a damaged marker read as %+v", m)
	}
}
