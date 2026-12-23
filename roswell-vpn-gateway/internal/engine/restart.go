// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/localstate"
)

// RestartIKE restarts the IKE daemons of these Outside interfaces
// ("OUT-0001"), or every one when none is named, on an admin's request
// (vgw restart ike, D340): after an upgrade of strongSwan or OpenSSL, or
// what the watchdog left to an admin. The running configuration is then
// applied again, which loads their VPN Connections into them; their
// tunnels are negotiated again. Only daemons that run are restarted: an
// Outside interface without a VPN Connection has none.
func (e *Engine) RestartIKE(ctx context.Context, c *config.Config, st *localstate.State, outsides []string) ([]string, error) {
	services, err := e.P.IKEServices(ctx)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, label := range services {
		have[strings.TrimPrefix(label, "VR-")] = true
	}
	// Those the running configuration has VPN Connections on: a daemon's
	// files left without one are the apply's to remove, not to start.
	used := map[string]bool{}
	for _, v := range c.VPNConnections {
		if ref, ok := config.ParseInterface(v.OutsideInterface); ok && ref.Outside {
			used[ref.Parent()] = true
		}
	}
	var which []string
	if len(outsides) == 0 {
		for _, label := range services {
			if out := strings.TrimPrefix(label, "VR-"); used[out] {
				which = append(which, out)
			}
		}
		if len(which) == 0 {
			return nil, errors.New("no IKE daemon runs, because no Outside interface has a VPN Connection")
		}
	}
	for _, out := range outsides {
		ref, ok := config.ParseInterface(out)
		if !ok || !ref.Outside || ref.Parent() != out {
			return nil, fmt.Errorf("%s is not an Outside interface (OUT-0001, ...)", out)
		}
		if !have[out] || !used[out] {
			return nil, fmt.Errorf("%s has no IKE daemon, because no VPN Connection uses it", out)
		}
		which = append(which, out)
	}
	var report []string
	for _, out := range which {
		inst, ok := outsideOfLabel("VR-" + out)
		if !ok {
			return report, fmt.Errorf("%s is not an Outside interface", out)
		}
		if _, _, err := e.P.StartIKE(ctx, inst, true); err != nil {
			return report, err
		}
		report = append(report, "IKE daemon for "+out+" restarted on request")
	}
	more, err := e.Apply(ctx, c, st)
	return append(report, more...), err
}
