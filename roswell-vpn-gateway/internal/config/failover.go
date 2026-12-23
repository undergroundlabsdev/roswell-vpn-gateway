// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import "net/netip"

// ClusterAddresses are addresses that belong to the cluster and not to
// either member (D248): one member holds them all, and when it fails the
// other takes them. A VPN Connection whose Local Address is a cluster
// address is a Failover tunnel: it is up on the member that holds the
// addresses, and nowhere else. The addresses move by VRRP (version 3,
// unicast) between the members' Outside interfaces.
type ClusterAddresses struct {
	// VRID is the VRRP virtual router ID, 1 to 255; it must differ from
	// that of any other VRRP router on the same Outside networks. 0: 51.
	VRID int `yaml:"vrid,omitempty"`
	// Preferred is the UUID of the member that holds the addresses whenever
	// it can (D265): it takes them back when it returns. Empty: neither
	// is preferred, and the addresses stay where a failure moved them.
	Preferred  string             `yaml:"preferred,omitempty"`
	Interfaces []ClusterInterface `yaml:"interfaces,omitempty"`
}

// ClusterInterface is the cluster addresses of one interface, each with
// its prefix length.
type ClusterInterface struct {
	Label     string   `yaml:"label"`
	Addresses []string `yaml:"addresses,omitempty"`
}

// DefaultVRID is the virtual router ID when none is set.
const DefaultVRID = 51

// On reports whether there is a cluster address.
func (ca *ClusterAddresses) On() bool {
	if ca == nil {
		return false
	}
	for _, in := range ca.Interfaces {
		if len(in.Addresses) > 0 {
			return true
		}
	}
	return false
}

// PreferredHere reports whether the gateway whose view this is is the
// preferred member for the cluster addresses.
func (c *Config) PreferredHere() bool {
	return c.ClusterAddresses != nil && c.ClusterAddresses.Preferred != "" && c.ClusterAddresses.Preferred == c.gateway
}

// ID is the virtual router ID in use.
func (ca *ClusterAddresses) ID() int {
	if ca == nil || ca.VRID == 0 {
		return DefaultVRID
	}
	return ca.VRID
}

// ClusterAddressesOf returns the cluster addresses of an interface.
func (c *Config) ClusterAddressesOf(label string) []netip.Prefix {
	var out []netip.Prefix
	if c.ClusterAddresses == nil {
		return nil
	}
	for _, in := range c.ClusterAddresses.Interfaces {
		if in.Label != label {
			continue
		}
		for _, a := range in.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// Failover reports whether the VPN Connection ends on a cluster address.
func (c *Config) Failover(v *VPNConnection) bool {
	local, err := ParseAddr(v.LocalAddress)
	if err != nil {
		return false
	}
	for _, p := range c.ClusterAddressesOf(v.OutsideInterface) {
		if p.Addr() == local {
			return true
		}
	}
	return false
}

// PeerAddresses returns the other member's own addresses on an interface:
// where VRRP is spoken to. Nil on a gateway by itself.
func (c *Config) PeerAddresses(label string) []string { return c.peerAddrs[label] }

// SetPeerAddresses is for a configuration made without a shared file.
func (c *Config) SetPeerAddresses(m map[string][]string) { c.peerAddrs = m }

func (c *Config) validateClusterAddresses(ps *problems) {
	ca := c.ClusterAddresses
	if ca == nil {
		return
	}
	const where = "Cluster addresses"
	if ca.VRID < 0 || ca.VRID > 255 {
		ps.add(where, "the VRRP virtual router ID must be 1 to 255")
	}
	if ca.Preferred != "" {
		known := ca.Preferred == c.gateway
		for _, g := range c.OtherGateways() {
			known = known || g.UUID == ca.Preferred
		}
		if !known {
			ps.add(where, "the preferred member is not a gateway of this configuration")
		}
	}
	own := map[netip.Addr]string{}
	kind := map[string]bool{} // label: is Outside
	for _, in := range c.Interfaces {
		if ref, ok := ParseInterface(in.Label); ok {
			kind[in.Label] = ref.Outside
		}
		for _, a := range in.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				own[p.Addr()] = in.Label
			}
		}
	}
	seenLabel, seenAddr := map[string]bool{}, map[netip.Addr]bool{}
	outside := false
	for _, in := range ca.Interfaces {
		isOut, ok := kind[in.Label]
		switch {
		case !ok:
			ps.add(where, "interface %q does not exist", in.Label)
			continue
		case seenLabel[in.Label]:
			ps.add(where, "%s is given two times", in.Label)
		}
		seenLabel[in.Label] = true
		for _, a := range in.Addresses {
			p, err := netip.ParsePrefix(a)
			switch {
			case err != nil:
				ps.add(where, "%s: %q is not an address with its prefix length, such as 192.0.2.10/24", in.Label, a)
				continue
			case !p.Addr().IsValid() || p.Addr().IsUnspecified() || p.Addr().IsLinkLocalUnicast() || p.Addr().IsMulticast() || p.Addr().IsLoopback():
				ps.add(where, "%s: %s cannot be a cluster address", in.Label, a)
			case seenAddr[p.Addr()]:
				ps.add(where, "%s is given two times", p.Addr())
			case own[p.Addr()] != "":
				ps.add(where, "%s is the own address of this gateway on %s. A cluster address must not be the address of a member", p.Addr(), own[p.Addr()])
			}
			seenAddr[p.Addr()] = true
			outside = outside || isOut
		}
	}
	if ca.On() && !outside {
		ps.add(where, "at least one Outside interface must have a cluster address. The members monitor each other on it")
	}
}
