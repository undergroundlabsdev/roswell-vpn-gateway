// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
)

// The tunnels a commit ends are closed before anything else changes (D331):
// while the packet filter still lets their peers in and their ports and
// addresses are still there, so that the IKE delete reaches the peer and
// its answer comes back. Before, the filter closed first and the delete
// never got through: the peer kept the tunnel until its own DPD gave up,
// and the gateway kept the SA for minutes.
const (
	// DefaultCloseWait is how long a peer is given to answer the delete
	// of one IKE SA.
	DefaultCloseWait = 5 * time.Second
	// DefaultCloseBudget bounds the time one apply waits for peers in all;
	// past it, the IKE SAs left are closed without waiting for an answer.
	DefaultCloseBudget = 20 * time.Second
)

// keptSA is what the configuration keeps of one VPN Connection's tunnel:
// the address it is made from and the peers it may be made with.
type keptSA struct {
	local netip.Addr
	peers []netip.Addr
}

// keptSAs returns, by IKE daemon (the label of its outside instance) and by
// VPN Connection, the tunnels the configuration keeps: those of the VPN
// Connections the daemon is to be given, as vpnrender renders them.
func (e *Engine) keptSAs(c *config.Config) map[string]map[string]keptSA {
	out := map[string]map[string]keptSA{}
	for i := range c.VPNConnections {
		v := c.Resolved(&c.VPNConnections[i])
		ref, ok := config.ParseInterface(v.OutsideInterface)
		if !v.IsEnabled() || !ok || !ref.Outside {
			continue
		}
		local, _ := netip.ParseAddr(v.LocalAddress)
		k := keptSA{local: local.Unmap()}
		for _, peer := range v.PeerAddresses {
			if a, err := netip.ParseAddr(peer); err == nil {
				k.peers = append(k.peers, a.Unmap())
			} else if config.IsHostName(peer) && e.Resolve != nil {
				if a, ok := e.Resolve(peer, local.Is4()); ok {
					k.peers = append(k.peers, a.Unmap())
				}
			}
		}
		// A peer with no address yet is not loaded: its tunnel ends too.
		if len(k.peers) == 0 {
			continue
		}
		label := platform.Instance{Kind: platform.Outside, Number: ref.Number}.Label()
		if out[label] == nil {
			out[label] = map[string]keptSA{}
		}
		out[label][v.Name] = k
	}
	return out
}

// whyEnds says why the configuration ends an IKE SA of the daemon of an
// outside instance, or "" when it keeps it.
func whyEnds(kept map[string]map[string]keptSA, label string, sa platform.IKESA) string {
	k, ok := kept[label][sa.Name]
	switch {
	case !ok:
		for other, names := range kept {
			if _, there := names[sa.Name]; there {
				return "it moved to " + strings.TrimPrefix(other, "VR-")
			}
		}
		return "removed or disabled"
	case k.local.IsValid() && sa.Local.IsValid() && sa.Local != k.local:
		return "its local address changed"
	case sa.Remote.IsValid() && !slices.Contains(k.peers, sa.Remote):
		return "its peer address changed"
	}
	return ""
}

// outsideOfLabel reads the label of an IKE daemon's outside instance.
func outsideOfLabel(label string) (platform.Instance, bool) {
	n, err := strconv.Atoi(strings.TrimPrefix(label, "VR-OUT-"))
	in := platform.Instance{Kind: platform.Outside, Number: n}
	if err != nil || !strings.HasPrefix(label, "VR-OUT-") || in.Valid() != nil || in.Label() != label {
		return platform.Instance{}, false
	}
	return in, true
}

// endedSA is an IKE SA that the configuration ends, and why.
type endedSA struct {
	platform.IKESA
	why string
}

// endedSAs lists the IKE SAs in the daemon of an outside instance that the
// configuration ends.
func (e *Engine) endedSAs(ctx context.Context, c *config.Config, out platform.Instance) []endedSA {
	sas, err := e.P.IKESAs(ctx, out)
	if err != nil || len(sas) == 0 {
		return nil
	}
	kept := e.keptSAs(c)
	var ended []endedSA
	for _, sa := range sas {
		if why := whyEnds(kept, out.Label(), sa); why != "" {
			ended = append(ended, endedSA{sa, why})
		}
	}
	return ended
}

// sayClosedAtLoad names the IKE SAs that the daemon of an outside instance
// had before it was given its configuration, that the configuration ends,
// and that are gone now without closeEnded closing them: the daemon itself
// closes the IKE SAs of a connection it unloads when that connection
// starts by itself (strongSwan's start action "start"). A peer that starts
// again at once after the first close (Libreswan's auto=start did, in the
// lab) gets such an SA between the first close and the load, and the
// report named only the first close (D339).
func (e *Engine) sayClosedAtLoad(ctx context.Context, out platform.Instance, before []endedSA, closed map[uint32]bool, say func(string, ...any)) {
	if len(before) == 0 {
		return
	}
	now, err := e.P.IKESAs(ctx, out)
	if err != nil {
		return
	}
	there := map[uint32]bool{}
	for _, sa := range now {
		there[sa.ID] = true
	}
	for _, sa := range before {
		if closed[sa.ID] || there[sa.ID] {
			continue
		}
		peer := "its peer"
		if sa.Remote.IsValid() {
			peer = sa.Remote.String()
		}
		say("VPN Connection %s: IKE SA #%d with %s closed by the IKE daemon when its new configuration was loaded (%s)", sa.Name, sa.ID, peer, sa.why)
	}
}

// closeEnded closes the IKE SAs, in the daemons of these outside instances,
// that the configuration ends. With wait 0 it does not wait for the peers;
// otherwise each is given wait, all together budget. It says what it did,
// and returns the numbers of the IKE SAs it closed or tried to.
func (e *Engine) closeEnded(ctx context.Context, c *config.Config, labels []string, wait, budget time.Duration, say func(string, ...any)) map[uint32]bool {
	var kept map[string]map[string]keptSA
	return e.closeSAs(ctx, labels, func(label string, sa platform.IKESA) string {
		if kept == nil {
			kept = e.keptSAs(c)
		}
		return whyEnds(kept, label, sa)
	}, wait, budget, say)
}

// CloseVPN closes the IKE SAs, of the VPN Connections a configuration has
// here, for which why gives a reason (D361), as a commit closes those it
// ends, and no other. It says what it did, and returns how many.
func (e *Engine) CloseVPN(ctx context.Context, c *config.Config, why func(v *config.VPNConnection, sa platform.IKESA) string, say func(string, ...any)) int {
	mine := map[string]map[string]*config.VPNConnection{}
	for i := range c.VPNConnections {
		v := &c.VPNConnections[i]
		ref, ok := config.ParseInterface(v.OutsideInterface)
		if !v.IsEnabled() || !ok || !ref.Outside {
			continue
		}
		label := platform.Instance{Kind: platform.Outside, Number: ref.Number}.Label()
		if mine[label] == nil {
			mine[label] = map[string]*config.VPNConnection{}
		}
		mine[label][v.Name] = v
	}
	var labels []string
	for l := range mine {
		labels = append(labels, l)
	}
	slices.Sort(labels)
	return len(e.closeSAs(ctx, labels, func(label string, sa platform.IKESA) string {
		if v := mine[label][sa.Name]; v != nil {
			return why(v, sa)
		}
		return ""
	}, e.closeWait(), e.closeBudget(), say))
}

// closeSAs closes the IKE SAs, in the daemons of these outside instances,
// that end gives a reason for.
func (e *Engine) closeSAs(ctx context.Context, labels []string, end func(label string, sa platform.IKESA) string, wait, budget time.Duration, say func(string, ...any)) map[uint32]bool {
	closed := map[uint32]bool{}
	// The time spent closing so far: what the budget is counted against.
	var spent time.Duration
	for _, label := range labels {
		out, ok := outsideOfLabel(label)
		if !ok {
			continue
		}
		sas, err := e.P.IKESAs(ctx, out)
		if err != nil || len(sas) == 0 {
			// A daemon that does not run has no SA to close.
			continue
		}
		for _, sa := range sas {
			why := end(label, sa)
			if why == "" {
				continue
			}
			w := wait
			if left := budget - spent; left < w {
				w = max(left, 0)
			}
			peer := "its peer"
			if sa.Remote.IsValid() {
				peer = sa.Remote.String()
			}
			what := fmt.Sprintf("VPN Connection %s: IKE SA #%d with %s closed (%s)", sa.Name, sa.ID, peer, why)
			closed[sa.ID] = true
			began := time.Now()
			forced, err := e.P.CloseIKESA(ctx, out, sa.ID, w)
			spent += time.Since(began)
			switch {
			case err != nil:
				say("VPN Connection %s: IKE SA #%d with %s could not be closed (%s): %v", sa.Name, sa.ID, peer, why, err)
			case !forced && w == 0:
				// Not waited for, a close is always forced: one that is
				// not was over before it was asked for.
				say("%s. The IKE daemon or the peer closed it before the gateway asked", what)
			case !forced:
				say("%s. The peer confirmed the delete", what)
			case w > 0:
				say("%s. The peer did not answer the delete in %v", what, w)
			default:
				say("%s. The gateway did not wait for the peer", what)
			}
		}
	}
	return closed
}

func (e *Engine) closeWait() time.Duration {
	if e.CloseWait > 0 {
		return e.CloseWait
	}
	return DefaultCloseWait
}

func (e *Engine) closeBudget() time.Duration {
	if e.CloseBudget > 0 {
		return e.CloseBudget
	}
	return DefaultCloseBudget
}
