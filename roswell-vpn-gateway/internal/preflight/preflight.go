// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package preflight examines a Linux install before anything is changed
// (INSTALL §1 step 1 and §2). It only reads.
package preflight

import (
	"context"
	"fmt"
	"strings"

	"roswell-vpn-gateway/internal/platform"
)

// Requirements. MinMemory is a little under 2 GB because a machine with
// 2 GB installed reports less than that to the operating system (the
// kernel's own memory is not counted): a 2 GB virtual machine shows about
// 1.9 GB. The finding says so, whether it passes or not (D355).
const (
	MinPorts  = 3
	MinMemory = 1800 << 20
	MinDisk   = 2 << 30
)

// Finding is the result of one check.
type Finding struct {
	Check  string
	OK     bool
	Detail string
	// Warn marks a finding that passes but that the admin should know
	// of (no default route, D302).
	Warn bool
	// Network marks the checks of the management interface and its
	// routes, which the setup wizard makes true itself (D305): it shows
	// the others before the management port is set up.
	Network bool
}

// Report is the result of all checks.
type Report struct {
	Findings   []Finding
	Ports      []platform.Port
	Management *platform.Port
	Routes     []platform.DefaultRoute
}

// OK reports whether every check passed.
func (r *Report) OK() bool {
	for _, f := range r.Findings {
		if !f.OK {
			return false
		}
	}
	return true
}

func (r *Report) add(check string, ok bool, format string, a ...any) {
	r.Findings = append(r.Findings, Finding{Check: check, OK: ok, Detail: fmt.Sprintf(format, a...)})
}

// net adds a finding about the management interface or its routes.
func (r *Report) net(check string, ok, warn bool, format string, a ...any) {
	r.Findings = append(r.Findings, Finding{Check: check, OK: ok, Warn: warn, Network: true, Detail: fmt.Sprintf(format, a...)})
}

// MachineOK reports whether every check that is not about the management
// network passed.
func (r *Report) MachineOK() bool {
	for _, f := range r.Findings {
		if !f.OK && !f.Network {
			return false
		}
	}
	return true
}

func state(p platform.Port) string {
	switch {
	case p.LinkUp:
		return "UP"
	case p.AdminUp:
		return "switched on, no link"
	}
	return "DOWN"
}

// Run performs every check. The checks do not stop at the first failure, so
// the admin sees everything that has to be fixed at once.
func Run(ctx context.Context, h platform.Host, n platform.Net) (*Report, error) {
	r := &Report{}
	r.add("Run as root", h.IsRoot(), "necessary to change the settings of the system")

	id, ver, err := h.OSRelease()
	switch {
	case err != nil:
		r.add("Operating system", false, "cannot read the release information: %v", err)
	default:
		ok := id == "debian" && ver == "13"
		// The name as people write it ("Debian", not os-release's "debian").
		found := fmt.Sprintf("found %s %s", osName(id), ver)
		if !ok {
			found += ". Debian 13 is necessary"
		}
		r.add("Operating system", ok, "%s", found)
	}
	arch := h.Arch()
	// amd64 alone (D310): ARM boards have too few Ethernet ports.
	if arch == "amd64" {
		r.add("Architecture", true, "found %s", arch)
	} else {
		r.add("Architecture", false, "found %s. The gateway runs only on amd64", arch)
	}

	if mem, err := h.MemoryBytes(); err != nil {
		r.add("Memory", false, "cannot read: %v", err)
	} else {
		r.add("Memory", mem >= MinMemory, "found %.1f GB usable. 2 GB of installed memory is necessary, which shows as %.1f GB usable or more",
			float64(mem)/(1<<30), float64(MinMemory)/(1<<30))
	}
	if disk, err := h.FreeDiskBytes(); err != nil {
		r.add("Disk space", false, "cannot read: %v", err)
	} else {
		r.add("Disk space", disk >= MinDisk, "found %.1f GB free. %d GB is necessary", float64(disk)/(1<<30), MinDisk>>30)
	}

	// The conversion has SSH take keys alone, in the middle of its steps:
	// what would stop it there is said before the first (D364).
	if err := h.SSHReady(ctx); err != nil {
		r.add("SSH server", false, "%v", err)
	} else {
		r.add("SSH server", true, "its settings are correct. The setup configures it to accept only keys")
	}

	if r.Ports, err = n.Ports(ctx); err != nil {
		return nil, err
	}
	if r.Routes, err = n.DefaultRoutes(ctx); err != nil {
		return nil, err
	}
	var list []string
	for _, p := range r.Ports {
		list = append(list, fmt.Sprintf("%s (%s)", p.Name, state(p)))
	}
	r.add("Ethernet interfaces", len(r.Ports) >= MinPorts, "found %d (at least %d are necessary): %s",
		len(r.Ports), MinPorts, strings.Join(list, ", "))

	// The link scan reads the state the operating system left; nothing is
	// switched on to look (INSTALL §2.2). Ports the product already holds in
	// one of its own routing instances are not counted, so that a re-run on
	// a converted machine passes.
	var up []int
	for i, p := range r.Ports {
		if p.LinkUp && p.InDefault {
			up = append(up, i)
		}
	}
	switch len(up) {
	case 1:
		r.Management = &r.Ports[up[0]]
		r.net("Management interface", true, false, "%s, the one interface with link up", r.Management.Name)
	case 0:
		r.net("Management interface", false, false, "no interface has link up. One interface with link up and an address is necessary")
	default:
		r.net("Management interface", false, false, "A maximum of one interface with link up is allowed. Found: %s. "+
			"Set the link of the other interfaces down, or remove their configuration. Then do the check again", strings.Join(list, ", "))
	}

	if r.Management != nil {
		var via []string
		for _, d := range r.Routes {
			if d.Port == r.Management.Name {
				fam := "IPv4"
				if d.V6 {
					fam = "IPv6"
				}
				gw := "no gateway"
				if d.Gateway.IsValid() {
					gw = "gateway " + d.Gateway.String()
				}
				via = append(via, fam+" "+gw)
			}
		}
		// No default route is allowed (D302): a gateway installed where
		// nothing leads out is reached from its own subnet.
		if len(via) > 0 {
			r.net("Default route", true, false, "through %s: %s", r.Management.Name, strings.Join(via, ", "))
		} else {
			r.net("Default route", true, true, "none: you can then reach the gateway only from its own subnet. "+
				"The name, time, authentication and log servers must also be in that subnet")
		}
		for _, d := range r.Routes {
			if d.Port != r.Management.Name {
				r.net("Default route", false, false, "a default route also goes through %s. Only the management interface can have a default route", d.Port)
			}
		}
	}
	return r, nil
}

// osName is the ID of /etc/os-release as people write the name: its first
// letter in upper case ("debian" is Debian, "ubuntu" Ubuntu).
func osName(id string) string {
	if id == "" {
		return "an unknown system"
	}
	return strings.ToUpper(id[:1]) + id[1:]
}
