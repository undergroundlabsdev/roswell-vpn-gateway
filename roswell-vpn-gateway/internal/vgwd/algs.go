// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"fmt"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/model"
)

// checkAlgorithms names what a VPN Connection's crypto profiles ask for
// that the installed strongSwan does not have (D269). What can be
// negotiated is what the installed strongSwan was built with (D268, D330:
// the product requires one with ML-KEM, but an admin may still have
// another). Only the IKE daemon's own algorithms are checked: everything
// of the IKE profile, and of the IPSec profile the key exchanges of a
// rekey (the PFS group and its post-quantum method, D333); the ones that
// encrypt the tunnel's traffic belong to the kernel.
//
// known is false while no IKE daemon runs: there is then nobody to ask.
func (d *daemon) checkAlgorithms(c *config.Config) (problems []string, known bool) {
	have, err := d.lx.IKEAlgorithms(d.ctx)
	if err != nil || len(have) == 0 {
		return nil, false
	}
	return algorithmProblems(c, have), true
}

// algorithmProblems is checkAlgorithms for the algorithms the IKE daemon
// has, by strongSwan's names.
func algorithmProblems(c *config.Config, have map[string]bool) (problems []string) {
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		if v.Unplaced() || (v.Enabled != nil && !*v.Enabled) {
			continue
		}
		missing := map[string]bool{}
		note := func(keywords ...string) {
			for _, k := range keywords {
				if t := model.TransformOf(k); t != "" && !have[t] {
					missing[model.Label(k)] = true
				}
			}
		}
		if p := c.IKE(v.IKEProfile); p != nil {
			note(p.Encryption...)
			note(p.Integrity...)
			note(p.PRF...)
			note(p.DH...)
			note(p.AdditionalKE...)
		}
		if p := c.IPsec(v.IPsecProfile); p != nil && p.PFSDH != "" {
			note(p.PFSDH)
			note(p.AdditionalKE...)
		}
		if len(missing) == 0 {
			continue
		}
		names := make([]string, 0, len(missing))
		for n := range missing {
			names = append(names, n)
		}
		sort.Strings(names)
		problems = append(problems, fmt.Sprintf("VPN Connection %s: its crypto profiles use %s, which the strongSwan installed on this gateway does not have. The tunnel cannot come up. Select different profiles, or disable the VPN Connection",
			v.Name, strings.Join(names, ", ")))
	}
	return problems
}

// missingAlgorithms lists the keywords of the product's catalog that the
// installed strongSwan does not have (D278), for the crypto profile pages.
// known is false while no IKE daemon runs.
func (d *daemon) missingAlgorithms() (missing []string, known bool) {
	have, err := d.lx.IKEAlgorithms(d.ctx)
	if err != nil || len(have) == 0 {
		return nil, false
	}
	for _, cat := range [][]model.Alg{model.Encryptions, model.Integrities, model.PRFs, model.DHGroups, model.PQKEMs} {
		for _, a := range cat {
			if a.Transform != "" && !have[a.Transform] {
				missing = append(missing, a.Name)
			}
		}
	}
	return missing, true
}
