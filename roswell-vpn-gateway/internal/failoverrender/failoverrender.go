// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package failoverrender writes the settings of the daemon that moves the
// cluster addresses between the members (keepalived, VRRP version 3; D248).
package failoverrender

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// Address is a cluster address and the device that carries it.
type Address struct {
	Prefix netip.Prefix
	Device string
}

// Instance is VRRP on one Outside interface: the members watch each other
// there, from Source to Peer.
type Instance struct {
	Name         string // the interface's label
	Device       string
	Source, Peer netip.Addr
	Addresses    []netip.Prefix // of the family of Source: the ones VRRP announces
}

// PreemptDelay is how long, in seconds, the preferred member has been back
// before it takes the cluster addresses again.
const PreemptDelay = 60

// Input is everything the file is made from.
type Input struct {
	VRID int
	// Preferred: this member is the preferred one (D265). It takes the
	// addresses back from the other once it has been back for PreemptDelay.
	Preferred bool
	Instances []Instance
	// More are the cluster addresses that move with the others and are not
	// announced: those of Inside interfaces, and those of the other family.
	More []Address
	// Track are the devices of the Inside interfaces with a cluster
	// address: a member that loses the link of one gives the addresses up.
	Track []string
}

// Render returns the file, and false when there is nothing to run.
func Render(in Input) (string, bool) {
	if len(in.Instances) == 0 {
		return "", false
	}
	sort.Slice(in.Instances, func(i, j int) bool { return in.Instances[i].Device < in.Instances[j].Device })
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	w("# Written by the Roswell VPN Gateway from its configuration. Do not edit:")
	w("# it is written again at the next commit.")
	w("global_defs {")
	w("    router_id roswell")
	w("    vrrp_version 3")
	w("}")
	// One member holds every cluster address, or none.
	w("vrrp_sync_group ROSWELL {")
	w("    group {")
	var names []string
	for _, i := range in.Instances {
		names = append(names, id(i.Name))
		w("        %s", id(i.Name))
	}
	w("    }")
	w("}")
	for n, i := range in.Instances {
		w("vrrp_instance %s {", names[n])
		// Both members start as the one that waits, with the same
		// priority, and neither takes the addresses back from the other:
		// they move only when the member that holds them fails.
		w("    state BACKUP")
		if in.Preferred {
			// The preferred member: the higher priority, and it takes the
			// addresses back, after a wait in which its links and routing
			// settle (D265).
			w("    priority 150")
			w("    preempt_delay %d", PreemptDelay)
		} else {
			w("    nopreempt")
			w("    priority 100")
		}
		w("    interface %s", i.Device)
		w("    virtual_router_id %d", in.VRID)
		w("    advert_int 1")
		// VRRP has no secret in version 3: an advert is taken only from
		// the other member, and only with the hop limit it was sent with,
		// 255, so that it was sent on this link (RFC 5798 §5.1.1.3; M11
		// of the review of D293). The packet filter checks the same.
		w("    unicast_ttl 255")
		w("    unicast_src_ip %s", i.Source)
		w("    unicast_peer {")
		w("        %s min_ttl 255", i.Peer)
		w("    }")
		w("    virtual_ipaddress {")
		for _, p := range i.Addresses {
			w("        %s dev %s", p, i.Device)
		}
		w("    }")
		if n == 0 && len(in.More) > 0 {
			w("    virtual_ipaddress_excluded {")
			for _, a := range in.More {
				w("        %s dev %s", a.Prefix, a.Device)
			}
			w("    }")
		}
		if n == 0 && len(in.Track) > 0 {
			w("    track_interface {")
			for _, d := range in.Track {
				w("        %s", d)
			}
			w("    }")
		}
		w("}")
	}
	return b.String(), true
}

// id makes a label a name the daemon takes.
func id(label string) string { return strings.ReplaceAll(label, "-", "_") }
