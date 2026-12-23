// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"log"
	"slices"
	"time"

	"roswell-vpn-gateway/internal/cfgstore"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

// adoptedBy is who made the revision that takes the setup's time servers.
const adoptedBy = "the time servers of the setup wizard (D372)"

// adoptSetupTime puts the time servers that a setup wizard chose into this
// gateway's section of the running configuration (D372), before the first
// apply of a start, so that the apply gives chrony those and not the
// default:
//
//   - the choice of this release's wizard, which it keeps for vgwd: it is
//     the admin's last word and replaces what the section has;
//   - the servers that the wizard of an earlier release wrote into
//     Debian's sources directory, when the section has no time setting.
//     The apply deletes that file once the section has a setting.
//
// Nothing is written in a cluster (the other member would make a revision
// of its own at its upgrade, and the admin would have to choose one of the
// two configurations), nor while an admin edits the candidate (a revision
// would drop it): the apply keeps the earlier setup's servers in use until
// then, and the next start tries again. Each step can run again: a start
// that stopped half way finds the section set, or the same values.
func adoptSetupTime(store *cfgstore.Store, lx *platform.Linux, clustered bool, now time.Time) {
	choice, fromWizard := lx.SetupTimeChoice()
	legacy := lx.SetupSourcesOfEarlierRelease()
	if !fromWizard && len(legacy) == 0 {
		return
	}
	forget := func() {
		if fromWizard {
			if err := lx.ForgetSetupTimeChoice(); err != nil {
				log.Printf("time servers: %v", err)
			}
		}
	}
	if clustered {
		if fromWizard {
			log.Print("time servers: the choice of the setup wizard is not put into the configuration, because this gateway is in a cluster")
			forget()
		}
		return
	}
	if store.Pending() {
		log.Print("time servers: the setup's time servers go into the configuration at a later start, because the candidate has changes")
		return
	}
	c, err := store.Running()
	if err != nil {
		log.Printf("time servers: %v", err)
		return
	}
	sys := config.System{}
	if c.System != nil {
		sys = *c.System
	}
	want := platform.TimeSync{Servers: sys.TimeServers, Off: sys.NoTimeServers}
	switch {
	case fromWizard:
		want = choice
	case len(sys.TimeServers) == 0 && !sys.NoTimeServers:
		want = platform.TimeSync{Servers: legacy}
	default:
		// The section has a setting: the apply deletes the old file.
		return
	}
	if !acceptable(want) {
		log.Printf("time servers: the setup's choice %q is not put into the configuration, because it is not valid", want.Servers)
		forget()
		return
	}
	if want.Off != sys.NoTimeServers || !slices.Equal(want.Servers, sys.TimeServers) {
		sys.TimeServers, sys.NoTimeServers = want.Servers, want.Off
		if want.Off {
			sys.TimeServers = nil
		}
		if sys.Empty() {
			c.System = nil
		} else {
			c.System = &sys
		}
		if err := store.Promote(c, now, adoptedBy); err != nil {
			log.Printf("time servers: the setup's choice could not be put into the configuration: %v", err)
			return
		}
		log.Print("time servers: the setup's choice is now in the configuration of this gateway; the one before is kept as a revision")
	}
	forget()
}

// acceptable reports whether validation accepts the time servers.
func acceptable(t platform.TimeSync) bool {
	if len(t.Servers) > 3 || (t.Off && len(t.Servers) > 0) {
		return false
	}
	seen := map[string]bool{}
	for _, s := range t.Servers {
		if !config.ValidTimeServer(s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}
