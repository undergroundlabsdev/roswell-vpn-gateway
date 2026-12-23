// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"net/netip"
	"strings"

	"roswell-vpn-gateway/internal/model"
)

// A pre-shared key that is kept goes only where it was entered for (D363):
// to the same peer addresses, between the same identities. Whoever may
// change a VPN Connection but was never given its key could otherwise have
// the gateway prove itself with it to a host of their own, and guess it
// there.

// peerSet are the addresses the gateway may talk to as the peer of v.
func (c *Config) peerSet(v *VPNConnection) map[string]bool {
	out := map[string]bool{}
	for _, p := range c.Peers(v) {
		p = strings.TrimSuffix(lower(p), ".")
		if a, err := netip.ParseAddr(p); err == nil {
			p = a.Unmap().String()
		}
		out[p] = true
	}
	return out
}

func within(some, all map[string]bool) bool {
	for p := range some {
		if !all[p] {
			return false
		}
	}
	return len(some) > 0
}

// keyFits reports whether a key that w, in one of these configurations, has
// may be kept for v in c: every peer address is one of w's, and the
// identities are w's.
//
// This gateway's own identity is its Local ID where it has an end of the VPN
// Connection. One that gets an end it never had may have any; but the end is
// not taken away in one step and made with another identity in the next
// (D365): the other configurations are asked as well, and an end goes only
// when another, the running one, still says what it was.
func (c *Config) keyFits(v *VPNConnection, from []*Config, in int, w *VPNConnection) bool {
	known := func(v *VPNConnection) bool {
		return v.OutsideInterface != "" || v.LocalAddress != "" || v.LocalID != (model.ID{})
	}
	if !within(c.peerSet(v), from[in].peerSet(w)) || v.PeerID != w.PeerID {
		return false
	}
	if known(v) && known(w) {
		return v.LocalID == w.LocalID
	}
	// What the others know of it. The last one is the running configuration.
	elsewhere, same, last := false, false, true
	for i, f := range from {
		if f == nil || i == in {
			continue
		}
		last = last && i < in
		for j := range f.VPNConnections {
			if o := &f.VPNConnections[j]; o.Name == v.Name && known(o) {
				elsewhere, same = true, same || o.LocalID == v.LocalID
			}
		}
	}
	if known(v) {
		return same || !elsewhere
	}
	return elsewhere || last || !known(w)
}

// KeyPeers notes, before an address object changes, which peer addresses
// the key of each VPN Connection is for.
func (c *Config) KeyPeers() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	for i := range c.VPNConnections {
		if v := &c.VPNConnections[i]; v.Auth.PSK != "" || v.Auth.PeerPSK != "" {
			out[v.Name] = c.peerSet(v)
		}
	}
	return out
}

// DropMovedKeys takes the keys from the VPN Connections whose peer is at
// another address since KeyPeers, as an address object they name changed or
// is gone; one that the running configuration has for the new address is
// put in, also where a change before this one took it out. It says what is
// to be entered again.
func (c *Config) DropMovedKeys(before map[string]map[string]bool, run *Config) (lost []string) {
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		was, had := before[v.Name]
		if !had || within(c.peerSet(v), was) {
			continue
		}
		for _, k := range []*string{&v.Auth.PSK, &v.Auth.PeerPSK} {
			if *k != "" {
				*k = Redacted
			}
		}
		one := &Config{VPNConnections: []VPNConnection{*v}, Addresses: c.Addresses}
		if missing := one.restoreFlat(run); len(missing) > 0 {
			v.Auth.PSK, v.Auth.PeerPSK = "", ""
			lost = append(lost, "VPN Connection "+v.Name+": the peer has a different address now, thus the gateway removed its pre-shared key. Type the key again in the VPN Connection")
			continue
		}
		v.Auth = one.VPNConnections[0].Auth
	}
	c.ReturnKeys(run)
	return lost
}

// ReturnKeys puts the keys of the running configuration into the VPN
// Connections that authenticate by pre-shared key and have none, where they
// fit (D365): an address that moved took them out and is back. Such a VPN
// Connection cannot be committed, and who was never given the key could
// only discard everything.
func (c *Config) ReturnKeys(run *Config) {
	if run == nil {
		return
	}
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		if v.Auth.Local.Method != "psk" || v.Auth.Peer.Method != "psk" || v.Auth.PSK != "" || v.Auth.PeerPSK != "" {
			continue
		}
		for j := range run.VPNConnections {
			w := &run.VPNConnections[j]
			if w.Name == v.Name && w.Auth.PSK != "" && w.Auth.Local.Method == "psk" && c.keyFits(v, []*Config{run}, 0, w) {
				v.Auth.PSK, v.Auth.PeerPSK = w.Auth.PSK, w.Auth.PeerPSK
			}
		}
	}
}
