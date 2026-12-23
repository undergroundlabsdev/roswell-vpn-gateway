// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"log"
	"strings"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
)

// opRestart restarts the IKE daemons on request (vgw restart ike, D340):
// what the watchdog leaves to an admin, and what the package's trigger
// asks after an upgrade of strongSwan or OpenSSL. Root only: the command
// line on the gateway, which only a superuser reaches (SSH with sudo,
// D321, D322) and the console; the API server never asks it.
func (d *daemon) opRestart(req control.Request, st *localstate.State) control.Response {
	if !req.Root {
		return fail("only root on the gateway can restart the IKE daemons (vgw restart ike)")
	}
	if req.Sub != control.RestartIKE {
		return fail("there is nothing to restart with the name %q", req.Sub)
	}
	c, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	report, err := d.eng.RestartIKE(d.ctx, c, st, strings.Fields(req.Name))
	// The restarts are vgwd's own: the look for daemons started again by
	// someone else does not apply the configuration a second time.
	d.noteIKE()
	if err != nil {
		return control.Response{Error: err.Error(), Report: report}
	}
	log.Printf("IKE daemons restarted on request of %s: %s", committer(req), restartWhich(req.Name))
	return control.Response{OK: true, Report: report}
}

// restartWhich is what a restart of the IKE daemons was asked for, in
// words.
func restartWhich(name string) string {
	if f := strings.Fields(name); len(f) > 0 {
		return strings.Join(f, ", ")
	}
	return "every Outside interface"
}
