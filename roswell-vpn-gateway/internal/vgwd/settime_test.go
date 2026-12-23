// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cfgstore"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

const timeUUID = "cf61d42d-5d44-4c47-9bd8-63845817669d"

func timeMachine(t *testing.T) (*platform.Linux, *cfgstore.Store) {
	t.Helper()
	lx := &platform.Linux{SysRoot: t.TempDir(), StateDir: t.TempDir()}
	store, err := cfgstore.Open(lx.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	store.SetGateway(timeUUID, "gw1")
	return lx, store
}

func legacySources(t *testing.T, lx *platform.Linux, text string) string {
	t.Helper()
	p := filepath.Join(lx.SysRoot, platform.LegacySetupSources)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func runningSystem(t *testing.T, store *cfgstore.Store) *config.System {
	t.Helper()
	c, err := store.Running()
	if err != nil {
		t.Fatal(err)
	}
	return c.System
}

// The setup wizard's choice goes into the gateway's section at vgwd's next
// start, once, also over what an earlier run of the wizard put there
// (D372).
func TestTheWizardsTimeChoiceGoesIntoTheSection(t *testing.T) {
	lx, store := timeMachine(t)
	now := time.Now()
	if err := lx.SaveSetupTimeChoice(platform.TimeSync{Servers: []string{"ntp.example.com"}}); err != nil {
		t.Fatal(err)
	}
	adoptSetupTime(store, lx, false, now)
	if s := runningSystem(t, store); s == nil || !slices.Equal(s.TimeServers, []string{"ntp.example.com"}) {
		t.Fatalf("the section: %+v", s)
	}
	if _, ok := lx.SetupTimeChoice(); ok {
		t.Fatal("the choice is kept after it was taken")
	}
	if h := store.History(); len(h) != 0 {
		// The first running configuration replaces none.
		t.Logf("history: %+v", h)
	}
	// Again with nothing waiting: nothing changes.
	rev := store.Meta().Revision
	adoptSetupTime(store, lx, false, now)
	if store.Meta().Revision != rev {
		t.Fatal("a start with nothing waiting made a revision")
	}
	// The wizard of a later setup chose off.
	if err := lx.SaveSetupTimeChoice(platform.TimeSync{Off: true}); err != nil {
		t.Fatal(err)
	}
	adoptSetupTime(store, lx, false, now)
	if s := runningSystem(t, store); s == nil || !s.NoTimeServers || len(s.TimeServers) != 0 {
		t.Fatalf("off: %+v", s)
	}
	// And then the default: nothing is set.
	if err := lx.SaveSetupTimeChoice(platform.TimeSync{}); err != nil {
		t.Fatal(err)
	}
	adoptSetupTime(store, lx, false, now)
	if s := runningSystem(t, store); s != nil {
		t.Fatalf("the default: %+v", s)
	}
}

// The servers that the setup wizard of an earlier release wrote become the
// gateway's setting at the first start after the upgrade, when the section
// has none; the apply then deletes their file.
func TestTheServersOfAnEarlierSetupGoIntoTheSection(t *testing.T) {
	lx, store := timeMachine(t)
	legacySources(t, lx, "# Written by the Roswell VPN Gateway setup (vgw-setup).\nserver ntp1.example.com iburst\nserver 192.0.2.123 iburst\n")
	adoptSetupTime(store, lx, false, time.Now())
	s := runningSystem(t, store)
	if s == nil || !slices.Equal(s.TimeServers, []string{"ntp1.example.com", "192.0.2.123"}) {
		t.Fatalf("the section: %+v", s)
	}
	h := store.History()
	if store.Meta().Revision != 1 || !strings.Contains(store.Meta().By, "time servers") {
		t.Fatalf("meta %+v, history %+v", store.Meta(), h)
	}
	// Idempotent: the section has them now.
	adoptSetupTime(store, lx, false, time.Now())
	if store.Meta().Revision != 1 {
		t.Fatal("taken over two times")
	}
}

// A setting in the section stays: the file of the earlier setup does not
// replace it.
func TestASettingWinsOverTheFileOfAnEarlierSetup(t *testing.T) {
	lx, store := timeMachine(t)
	c, _ := store.Running()
	c.System = &config.System{NoTimeServers: true}
	if err := store.Promote(c, time.Now(), "admin"); err != nil {
		t.Fatal(err)
	}
	legacySources(t, lx, "server ntp1.example.com iburst\n")
	adoptSetupTime(store, lx, false, time.Now())
	if s := runningSystem(t, store); s == nil || !s.NoTimeServers || len(s.TimeServers) != 0 || store.Meta().Revision != 1 {
		t.Fatalf("the section: %+v, revision %d", s, store.Meta().Revision)
	}
}

// In a cluster, a revision made by one member alone would meet one made by
// the other at its own upgrade, and the admin would have to choose one
// configuration: nothing is written then. The apply keeps the servers in
// use until an admin sets the time servers of that gateway. An admin who
// edits the candidate is not overtaken either: the next start tries again.
func TestNoTakeOverInAClusterOrOverACandidate(t *testing.T) {
	lx, store := timeMachine(t)
	legacy := legacySources(t, lx, "server ntp1.example.com iburst\n")
	adoptSetupTime(store, lx, true, time.Now())
	if s := runningSystem(t, store); s != nil || store.Meta().Revision != 0 {
		t.Fatalf("in a cluster: %+v", s)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("in a cluster, the file of the earlier setup is gone")
	}

	c, _ := store.Running()
	c.System = &config.System{Hostname: "gw-one"}
	if err := store.SetCandidate(c); err != nil {
		t.Fatal(err)
	}
	adoptSetupTime(store, lx, false, time.Now())
	if s := runningSystem(t, store); s != nil || store.Meta().Revision != 0 {
		t.Fatalf("over a candidate: %+v", s)
	}
	if cand, _ := store.Candidate(); cand.System == nil || cand.System.Hostname != "gw-one" {
		t.Fatal("the candidate is lost")
	}
}

// Values that validation refuses are not written into the configuration.
func TestAnInvalidFileOfAnEarlierSetupIsNotTaken(t *testing.T) {
	lx, store := timeMachine(t)
	legacySources(t, lx, "server a.example iburst\nserver b.example iburst\nserver c.example iburst\nserver d.example iburst\n")
	adoptSetupTime(store, lx, false, time.Now())
	if s := runningSystem(t, store); s != nil {
		t.Fatalf("four servers were taken: %+v", s)
	}
}
