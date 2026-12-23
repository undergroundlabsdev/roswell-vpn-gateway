// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"fmt"
	"net/netip"
	"sync"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/failoverrender"
)

// The roles of a member for the cluster addresses (D248).
const (
	RoleNone    = ""        // no cluster address is in use
	RoleActive  = "active"  // this member holds them
	RoleStandby = "standby" // the other member holds them, or nobody yet
	// RoleIdle: cluster addresses are configured and nothing moves them
	// (no other member, or no address to speak VRRP from).
	RoleIdle = "idle"
)

// Release hands the cluster addresses to the other member, on request.
func (e *Engine) Release(ctx context.Context) error {
	if e.RoleNow(ctx) != RoleActive {
		return fmt.Errorf("this member does not hold the cluster addresses. Only the member that holds them can move them to the other member")
	}
	e.fo.Lock()
	preferred := e.fo.preferred
	e.fo.Unlock()
	if preferred {
		return fmt.Errorf("this member is the preferred member. It will take the cluster addresses back in less than one minute. First, select the other member as preferred, or select no preferred member")
	}
	return e.P.ReleaseFailover(ctx)
}

// failover is what the engine last applied of the cluster addresses.
type failover struct {
	sync.Mutex
	role   string
	device string // where the first cluster address is, when held
	// preferred: this member takes the addresses back when it returns (D265).
	preferred bool
	addr      netip.Addr
}

// Role returns this member's role as the last apply saw it.
func (e *Engine) Role() string {
	e.fo.Lock()
	defer e.fo.Unlock()
	return e.fo.role
}

// RoleNow looks whether this member holds the cluster addresses now.
func (e *Engine) RoleNow(ctx context.Context) string {
	e.fo.Lock()
	dev, addr, role := e.fo.device, e.fo.addr, e.fo.role
	e.fo.Unlock()
	if role == RoleIdle {
		return RoleIdle
	}
	if role == RoleNone || dev == "" {
		return RoleNone
	}
	if e.P.HasAddress(ctx, dev, addr) {
		return RoleActive
	}
	return RoleStandby
}

// failoverPlan is the cluster addresses of a configuration on this
// gateway's devices.
type failoverPlan struct {
	in    failoverrender.Input
	leave map[string][]netip.Prefix
	// from: the other member, by Outside interface, for the packet filter.
	from  map[string]netip.Addr
	notes []string
}

func first(list []string, is4 bool) (netip.Addr, bool) {
	for _, a := range list {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is4() == is4 {
			return p.Addr(), true
		}
	}
	return netip.Addr{}, false
}

func planFailover(c *config.Config, dev map[string]string) failoverPlan {
	p := failoverPlan{leave: map[string][]netip.Prefix{}, from: map[string]netip.Addr{}}
	if !c.ClusterAddresses.On() {
		return p
	}
	p.in.VRID = c.ClusterAddresses.ID()
	p.in.Preferred = c.PreferredHere()
	for _, ci := range c.ClusterAddresses.Interfaces {
		addrs := c.ClusterAddressesOf(ci.Label)
		d := dev[ci.Label]
		ref, ok := config.ParseInterface(ci.Label)
		if !ok || d == "" || len(addrs) == 0 {
			continue
		}
		p.leave[d] = append(p.leave[d], addrs...)
		if !ref.Outside {
			for _, a := range addrs {
				p.in.More = append(p.in.More, failoverrender.Address{Prefix: a, Device: d})
			}
			p.in.Track = append(p.in.Track, d)
			continue
		}
		// The members watch each other on the Outside interface, in the
		// address family of its first cluster address.
		is4 := addrs[0].Addr().Is4()
		var own []string
		if in := c.Interface(ci.Label); in != nil {
			own = in.Addresses
		}
		src, ok1 := first(own, is4)
		peer, ok2 := first(c.PeerAddresses(ci.Label), is4)
		switch {
		case c.PeerAddresses(ci.Label) == nil && !ok2:
			p.notes = append(p.notes, "the cluster addresses of "+ci.Label+" are not in use, because this gateway has no other member or the other member has no address on "+ci.Label)
			continue
		case !ok1 || !ok2:
			p.notes = append(p.notes, "the cluster addresses of "+ci.Label+" are not in use. Each member must have its own address on this interface, of the same family as the first cluster address")
			continue
		}
		inst := failoverrender.Instance{Name: ci.Label, Device: d, Source: src, Peer: peer}
		for _, a := range addrs {
			if a.Addr().Is4() == is4 {
				inst.Addresses = append(inst.Addresses, a)
			} else {
				p.in.More = append(p.in.More, failoverrender.Address{Prefix: a, Device: d})
			}
		}
		p.in.Instances = append(p.in.Instances, inst)
		p.from[ref.Parent()] = peer
	}
	if len(p.in.Instances) == 0 {
		p.in.More, p.in.Track = nil, nil
	}
	return p
}
