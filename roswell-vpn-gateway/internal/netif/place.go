// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package netif decides where every port belongs and makes the kernel agree
// (SPEC §3 step 4, INSTALL §3). It runs at every start of vgwd, since no
// network configuration file is written for data ports (D14).
package netif

import (
	"context"
	"fmt"
	"strings"

	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// Installed are the routing instances every gateway has from the install
// on: the hold instance, the first outside instance and the first VPN
// Virtual Router (INSTALL §3.2, §3.3, §3.6).
var Installed = []platform.Instance{
	{Kind: platform.Hold},
	{Kind: platform.Outside, Number: 1},
	{Kind: platform.VPN, Number: 1},
}

// Step is one change the plan would make, in words for the admin.
type Step struct {
	Text string
	do   func(context.Context, platform.Net) error
}

// Plan is the list of changes that bring the kernel to the wanted placement.
// An empty plan means everything is already in place.
type Plan struct {
	Management platform.Port
	Steps      []Step
}

// MakePlan compares the machine with the wanted placement. assigned names
// the ports that already have a role from the configuration and are left
// where they are; every other port except the management interface is held.
//
// It refuses, with nothing planned, whenever the management interface
// cannot be identified with certainty: holding the wrong port locks the
// admin out.
func MakePlan(ctx context.Context, n platform.Net, mgmt localstate.Assignment, assigned map[string]bool) (*Plan, error) {
	ports, err := n.Ports(ctx)
	if err != nil {
		return nil, err
	}
	var m *platform.Port
	for i := range ports {
		if ports[i].Name == mgmt.Device {
			m = &ports[i]
		}
	}
	switch {
	case m == nil:
		return nil, fmt.Errorf("management interface %s is not found. Nothing was changed", mgmt.Device)
	case !strings.EqualFold(m.MAC, mgmt.MAC):
		return nil, fmt.Errorf("management interface %s has address %s, but the recorded address is %s. It is possible that the hardware was replaced. Nothing was changed",
			m.Name, m.MAC, mgmt.MAC)
	case !m.InDefault:
		return nil, fmt.Errorf("management interface %s is not in the default routing instance. Nothing was changed", m.Name)
	}
	have, err := n.Instances(ctx)
	if err != nil {
		return nil, err
	}
	exists := map[platform.Instance]bool{}
	for _, in := range have {
		exists[in] = true
	}
	p := &Plan{Management: *m}
	// Always applied: cheap, idempotent, and wrong to skip.
	p.Steps = append(p.Steps, Step{
		Text: "keep management services unreachable from every other routing instance",
		do:   func(ctx context.Context, n platform.Net) error { return n.IsolateManagement(ctx) },
	})
	for _, in := range Installed {
		in := in
		text := "check routing instance " + in.Label()
		if !exists[in] {
			text = "create routing instance " + in.Label()
		}
		p.Steps = append(p.Steps, Step{Text: text,
			do: func(ctx context.Context, n platform.Net) error { return n.EnsureInstance(ctx, in) }})
	}
	hold := platform.Instance{Kind: platform.Hold}
	for _, pt := range ports {
		pt := pt
		if pt.Name == m.Name || assigned[pt.Name] {
			continue
		}
		if pt.DefaultRoute {
			return nil, fmt.Errorf("port %s has a default route of the management routing instance. "+
				"Only the management interface can have one. Remove its configuration and try again. Nothing was changed", pt.Name)
		}
		held := pt.In != nil && *pt.In == hold
		text := fmt.Sprintf("check port %s in %s", pt.Name, hold.Label())
		if !held || !pt.AdminUp || len(pt.Addrs) > 0 {
			text = fmt.Sprintf("move port %s (%s) to %s: IPv6 off, addresses removed, link up", pt.Name, pt.MAC, hold.Label())
		}
		p.Steps = append(p.Steps, Step{Text: text,
			do: func(ctx context.Context, n platform.Net) error { return n.HoldPort(ctx, pt.Name) }})
	}
	return p, nil
}

// Apply carries out the plan in order and stops at the first failure.
func (p *Plan) Apply(ctx context.Context, n platform.Net) error {
	for _, s := range p.Steps {
		if err := s.do(ctx, n); err != nil {
			return fmt.Errorf("%s: %w", s.Text, err)
		}
	}
	return nil
}

// Changes returns the steps that change something, for display.
func (p *Plan) Changes() []string {
	var out []string
	for _, s := range p.Steps {
		if !strings.HasPrefix(s.Text, "check ") && !strings.HasPrefix(s.Text, "keep ") {
			out = append(out, s.Text)
		}
	}
	return out
}
