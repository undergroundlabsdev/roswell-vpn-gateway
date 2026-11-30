// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/vpnrender"
)

// States of a VPN Connection, as shown to an admin.
const (
	// Three states of the negotiation, kept short (D272): phase 1 and at
	// least one phase 2; phase 1 alone; neither.
	StateUp       = "up"
	StateP1       = "p1"
	StateDown     = "down"
	StateWaiting  = "waiting" // its peer's host name has no address yet
	StateDisabled = "disabled"
	// StateElsewhere: the VPN Connection has no end on this gateway; in a
	// cluster the other member may have one (D165).
	StateElsewhere = "not on this gateway"
	// StateStandby: a Failover tunnel on the member that does not hold the
	// cluster addresses (D248).
	StateStandby = "standby"
)

// TunnelStatus is the state of one VPN Connection.
type TunnelStatus struct {
	Name, State       string
	Outside           string // Outside interface label
	TunnelInterface   string
	Peer              string // as configured
	LocalID, PeerID   string // as negotiated
	IKE               string // "IKEv2"
	Since             string // "12 minutes"
	BytesIn, BytesOut uint64
	Parts, PartsUp    int // children wanted and installed
	// Detail is the IKE daemon's own listing of this VPN Connection, as
	// it is: both phases with their algorithms, times and counters.
	Detail string
}

var (
	reIKE   = regexp.MustCompile(`^(\S+): #\d+, (\w+), (IKEv[12])`)
	reChild = regexp.MustCompile(`^  (\S+): #\d+, reqid \d+, (\w+)`)
	reSince = regexp.MustCompile(`^  established (\d+)s ago`)
	reID    = regexp.MustCompile(`^  (local|remote)\s+'([^']*)'(?: @ (\S+?)\[\d+\])?`)
	reBytes = regexp.MustCompile(`^\s+(in|out)\s.*?(\d+) bytes`)
)

type sa struct {
	state, ike, local, remote string
	remoteAddr                string
	since                     int
	installed                 int
	in, out                   uint64
	text                      []string
}

// parseSAs reads the IKE daemon's own listing of its tunnels.
func parseSAs(text string) map[string]*sa {
	out := map[string]*sa{}
	var cur *sa
	for _, ln := range strings.Split(text, "\n") {
		if m := reIKE.FindStringSubmatch(ln); m != nil {
			// A connection may be listed more than once while it is
			// renegotiated: the established one counts.
			if old := out[m[1]]; old != nil && old.state == "ESTABLISHED" && m[2] != "ESTABLISHED" {
				cur = &sa{}
				continue
			}
			cur = &sa{state: m[2], ike: m[3], text: []string{ln}}
			out[m[1]] = cur
			continue
		}
		if cur == nil {
			continue
		}
		if strings.TrimSpace(ln) != "" {
			cur.text = append(cur.text, ln)
		}
		if m := reChild.FindStringSubmatch(ln); m != nil {
			if m[2] == "INSTALLED" {
				cur.installed++
			}
		} else if m := reSince.FindStringSubmatch(ln); m != nil {
			cur.since, _ = strconv.Atoi(m[1])
		} else if m := reID.FindStringSubmatch(ln); m != nil {
			if m[1] == "local" {
				cur.local = m[2]
			} else {
				cur.remote, cur.remoteAddr = m[2], m[3]
			}
		} else if m := reBytes.FindStringSubmatch(ln); m != nil {
			n, _ := strconv.ParseUint(m[2], 10, 64)
			if m[1] == "in" {
				cur.in += n
			} else {
				cur.out += n
			}
		}
	}
	return out
}

func ago(seconds int) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return strconv.Itoa(n) + " " + unit + "s"
	}
	switch {
	case seconds < 60:
		return plural(seconds, "second")
	case seconds < 3600:
		return plural(seconds/60, "minute")
	case seconds < 86400:
		return plural(seconds/3600, "hour")
	}
	return plural(seconds/86400, "day")
}

// Tunnels returns the state of every VPN Connection of a configuration.
func (e *Engine) Tunnels(ctx context.Context, c *config.Config) []TunnelStatus {
	sas := map[string]*sa{}
	waiting := map[string]bool{}
	if insts, err := vpnrender.Render(c, e.Resolve); err == nil {
		for _, inst := range insts {
			for _, u := range inst.Unresolved {
				waiting[u] = true
			}
			if len(inst.Connections) == 0 {
				continue
			}
			ref, _ := config.ParseInterface(inst.Outside)
			text, _ := e.P.IKEStatus(ctx, platform.Instance{Kind: platform.Outside, Number: ref.Number})
			for name, s := range parseSAs(text) {
				sas[name] = s
			}
		}
	}
	var out []TunnelStatus
	for i := range c.VPNConnections {
		v := c.Resolved(&c.VPNConnections[i])
		t := TunnelStatus{Name: v.Name, Outside: v.OutsideInterface, TunnelInterface: v.TunnelInterface, Peer: v.PeerAddresses.First(), Parts: 1}
		if ike := c.IKE(v.IKEProfile); ike != nil {
			local := !strings.Contains(v.LocalAddress, ":")
			t.Parts = len(vpnrender.Children(v, local, ike.Version))
		}
		s := sas[v.Name]
		switch {
		case v.Unplaced():
			t.State = StateElsewhere
		case !v.IsEnabled():
			t.State = StateDisabled
		case waiting[v.Name]:
			t.State = StateWaiting
		case c.Failover(v) && e.Role() != RoleActive:
			t.State = StateStandby
		case s == nil:
			t.State = StateDown
		case s.state != "ESTABLISHED":
			// Phase 1 is still being negotiated: not complete, so down.
			t.State, t.IKE, t.Detail = StateDown, s.ike, strings.Join(s.text, "\n")
		default:
			t.IKE, t.LocalID, t.PeerID, t.Since = s.ike, s.local, s.remote, ago(s.since)
			// With several addresses, the one the peer is reached at now:
			// not always the first (D300).
			if len(v.PeerAddresses) > 1 && s.remoteAddr != "" {
				t.Peer = s.remoteAddr
			}
			t.BytesIn, t.BytesOut, t.PartsUp = s.in, s.out, s.installed
			t.Detail = strings.Join(s.text, "\n")
			t.State = StateUp
			if s.installed == 0 {
				t.State = StateP1
			}
		}
		out = append(out, t)
	}
	return out
}
