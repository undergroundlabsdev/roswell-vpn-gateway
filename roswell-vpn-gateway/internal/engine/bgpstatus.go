// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
)

// BGPStatus reports BGP of one Virtual Router as the routing daemon runs
// it (D226): every neighbor with its state, and the whole BGP table. With
// a neighbor named, that neighbor in full as well.
func (e *Engine) BGPStatus(ctx context.Context, c *config.Config, vr, neighbor string) (*control.BGPStatus, error) {
	v := c.VR(vr)
	if v == nil {
		return nil, fmt.Errorf("there is no Virtual Router %s", vr)
	}
	out := &control.BGPStatus{VirtualRouter: v.Name, Peers: []control.BGPPeerStatus{}, Routes: []control.BGPTableRoute{}}
	if v.BGP == nil {
		return out, nil
	}
	out.Running, out.LocalAS, out.RouterID = v.BGP.IsEnabled() && v.BGP.ASN != 0, v.BGP.ASN, v.BGP.RouterID
	num, _ := config.VRNumber(v.Name)
	inst := e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: num})
	summary, _ := e.P.BGPSummary(ctx)
	peers := parseBGP(summary)[inst]
	for i := range v.BGP.Neighbors {
		n := &v.BGP.Neighbors[i]
		ps := control.BGPPeerStatus{Address: n.ID(), Description: n.Description, Profile: n.Profile, RemoteAS: n.RemoteAS, BFD: n.BFD, State: "down"}
		if g := c.PeerProfile(n.Profile); g != nil {
			if ps.RemoteAS == 0 {
				ps.RemoteAS = g.RemoteAS
			}
			ps.BFD = ps.BFD || g.BFD
		}
		if !n.IsEnabled() || !v.BGP.IsEnabled() {
			ps.State = "disabled"
		} else {
			for j, p := range peers[n.Address] {
				ps.Received += p.PfxRcd
				ps.Sent += p.PfxSnt
				if j == 0 {
					ps.Detail, ps.Since, ps.MsgReceived, ps.MsgSent = p.State, p.PeerUptime, p.MsgRcvd, p.MsgSent
				}
				switch p.State {
				case "Established":
					ps.State = "up"
				case "Idle", "Idle (Admin)", "Idle (PfxCt)":
				default:
					if ps.State != "up" {
						ps.State = "connecting"
					}
				}
			}
		}
		out.Peers = append(out.Peers, ps)
	}
	if out.Running {
		for _, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
			text, _ := e.P.BGPTable(ctx, inst, fam)
			rid, routes := bgpTable(text, fam)
			if out.RouterID == "" {
				out.RouterID = rid
			}
			routes, more := boundRoutes(routes)
			out.Routes, out.RoutesMore = append(out.Routes, routes...), out.RoutesMore+more
		}
	}
	if neighbor != "" {
		addr, err := netip.ParseAddr(neighbor)
		if err != nil {
			return nil, fmt.Errorf("%s is not an address", neighbor)
		}
		known := false
		for i := range v.BGP.Neighbors {
			if a, e2 := netip.ParseAddr(v.BGP.Neighbors[i].Address); e2 == nil && a == addr {
				known = true
			}
		}
		if !known {
			return nil, fmt.Errorf("%s is not a BGP neighbor of %s", neighbor, vr)
		}
		text, _ := e.P.BGPNeighborDetail(ctx, inst, addr)
		out.Peer = bgpPeerDetail(text, addr.String())
	}
	return out, nil
}

// maxASPath is how much of an AS path a table shows, in characters: a
// neighbor may send one of thousands.
const maxASPath = 300

func shortPath(p string) string {
	if len(p) > maxASPath {
		return p[:maxASPath] + " ..."
	}
	return p
}

// boundRoutes keeps at most MaxRoutes paths of a table, and says how many
// are left out. Each neighbor has its share, so that one that announces
// very many does not push the others' out of sight (D363).
func boundRoutes(all []control.BGPTableRoute) (out []control.BGPTableRoute, more int) {
	for i := range all {
		all[i].ASPath = shortPath(all[i].ASPath)
	}
	if len(all) <= MaxRoutes {
		return all, 0
	}
	count := map[string]int{}
	for _, r := range all {
		count[r.From]++
	}
	// What those that have few leave goes to the others.
	var froms []string
	for f := range count {
		froms = append(froms, f)
	}
	sort.Slice(froms, func(i, j int) bool {
		a, b := froms[i], froms[j]
		return count[a] < count[b] || count[a] == count[b] && a < b
	})
	share, left := map[string]int{}, MaxRoutes
	for i, f := range froms {
		share[f] = min(count[f], left/(len(froms)-i))
		left -= share[f]
	}
	for _, r := range all {
		if share[r.From] > 0 {
			share[r.From]--
			out = append(out, r)
		}
	}
	return out, len(all) - len(out)
}

// bgpTable reads "show bgp vrf X <family> unicast json": every path of
// every network, the best first.
func bgpTable(text, family string) (routerID string, out []control.BGPTableRoute) {
	var top struct {
		RouterID string `json:"routerId"`
		Routes   map[string][]struct {
			Valid     bool   `json:"valid"`
			Best      bool   `json:"bestpath"`
			Multipath bool   `json:"multipath"`
			Reason    string `json:"selectionReason"`
			Metric    *int   `json:"metric"`
			LocPrf    *int   `json:"locPrf"`
			Weight    int    `json:"weight"`
			PeerID    string `json:"peerId"`
			Path      string `json:"path"`
			Origin    string `json:"origin"`
			Nexthops  []struct {
				IP    string `json:"ip"`
				Scope string `json:"scope"`
				Used  bool   `json:"used"`
			} `json:"nexthops"`
		} `json:"routes"`
	}
	if json.Unmarshal([]byte(text), &top) != nil {
		return "", nil
	}
	for prefix, paths := range top.Routes {
		for _, p := range paths {
			r := control.BGPTableRoute{Family: family, Prefix: prefix, ASPath: p.Path, Origin: p.Origin, LocalPref: -1, Metric: -1, Weight: p.Weight,
				Valid: p.Valid, Best: p.Best, Multipath: p.Multipath, Reason: p.Reason}
			if p.PeerID != "(unspec)" {
				r.From = p.PeerID
			}
			for _, h := range p.Nexthops {
				if r.NextHop == "" || h.Scope == "global" || h.Used {
					r.NextHop = h.IP
				}
			}
			if p.Metric != nil {
				r.Metric = *p.Metric
			}
			if p.LocPrf != nil {
				r.LocalPref = *p.LocPrf
			}
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Prefix != b.Prefix {
			pa, e1 := netip.ParsePrefix(a.Prefix)
			pb, e2 := netip.ParsePrefix(b.Prefix)
			if e1 == nil && e2 == nil {
				if c := pa.Addr().Compare(pb.Addr()); c != 0 {
					return c < 0
				}
				return pa.Bits() < pb.Bits()
			}
			return a.Prefix < b.Prefix
		}
		if a.Best != b.Best {
			return a.Best
		}
		return a.From < b.From
	})
	return top.RouterID, out
}

// bgpPeerDetail reads "show bgp vrf X neighbors A json".
func bgpPeerDetail(text, address string) *control.BGPPeerDetail {
	d := &control.BGPPeerDetail{Address: address, State: "down", Capabilities: []string{}, Messages: []control.BGPMessages{}, Families: []control.BGPPeerFamily{}, Dropped4: []control.BGPCount{}}
	var all map[string]json.RawMessage
	if json.Unmarshal([]byte(text), &all) != nil || all[address] == nil {
		return d
	}
	var n struct {
		RemoteAS  uint32                                     `json:"remoteAs"`
		LocalAS   uint32                                     `json:"localAs"`
		External  bool                                       `json:"nbrExternalLink"`
		Hostname  string                                     `json:"hostname"`
		PeerGroup string                                     `json:"peerGroup"`
		RemoteID  string                                     `json:"remoteRouterId"`
		State     string                                     `json:"bgpState"`
		Up        string                                     `json:"bgpTimerUpString"`
		Hold      int                                        `json:"bgpTimerHoldTimeMsecs"`
		Keepalive int                                        `json:"bgpTimerKeepAliveIntervalMsecs"`
		Caps      map[string]json.RawMessage                 `json:"neighborCapabilities"`
		GR        struct{ LocalGrMode, RemoteGrMode string } `json:"gracefulRestartInfo"`
		Msgs      map[string]int                             `json:"messageStats"`
		Prefix    map[string]int                             `json:"prefixStats"`
		AF        map[string]struct {
			Accepted int `json:"acceptedPrefixCounter"`
			Sent     int `json:"sentPrefixCounter"`
		} `json:"addressFamilyInfo"`
		Established int    `json:"connectionsEstablished"`
		Dropped     int    `json:"connectionsDropped"`
		LastReset   string `json:"lastResetDueTo"`
		LastResetMs int64  `json:"lastResetTimerMsecs"`
		HostLocal   string `json:"hostLocal"`
		PortLocal   int    `json:"portLocal"`
		HostForeign string `json:"hostForeign"`
		PortForeign int    `json:"portForeign"`
		BFD         *struct {
			Status string `json:"status"`
			Mult   int    `json:"detectMultiplier"`
			Rx     int    `json:"rxMinInterval"`
			Tx     int    `json:"txMinInterval"`
		} `json:"peerBfdInfo"`
	}
	if json.Unmarshal(all[address], &n) != nil {
		return d
	}
	d.Found, d.Detail, d.RemoteAS, d.LocalAS, d.External = true, n.State, n.RemoteAS, n.LocalAS, n.External
	d.RemoteRouterID, d.Hostname, d.Profile = n.RemoteID, n.Hostname, n.PeerGroup
	d.HoldTime, d.Keepalive = n.Hold/1000, n.Keepalive/1000
	d.Established, d.Dropped, d.LastReset = n.Established, n.Dropped, n.LastReset
	d.GRLocal, d.GRRemote = n.GR.LocalGrMode, n.GR.RemoteGrMode
	switch n.State {
	case "Established":
		d.State, d.Since = "up", n.Up
	case "Idle", "Idle (Admin)", "Idle (PfxCt)":
	default:
		d.State = "connecting"
	}
	if n.HostLocal != "" {
		d.LocalAddress = netip.AddrPortFrom(mustAddr(n.HostLocal), uint16(n.PortLocal)).String()
		d.RemoteAddress = netip.AddrPortFrom(mustAddr(n.HostForeign), uint16(n.PortForeign)).String()
	}
	if n.LastResetMs > 0 {
		d.LastResetAgo = span(n.LastResetMs / 1000)
	}
	if n.BFD != nil {
		d.BFD = fmt.Sprintf("%s, %d × %d ms", strings.ToLower(n.BFD.Status), n.BFD.Mult, n.BFD.Rx)
	}
	for name, raw := range n.Caps {
		// A capability is a word ("advertisedAndReceived") or a table per
		// family; the word, or that it is there, is enough here.
		// Values that are not capabilities ride along in the same table.
		if strings.HasSuffix(name, "Msecs") || strings.HasSuffix(name, "ByPeer") {
			continue
		}
		var word string
		if json.Unmarshal(raw, &word) == nil {
			d.Capabilities = append(d.Capabilities, capName(name)+": "+capWord(word))
		} else {
			d.Capabilities = append(d.Capabilities, capName(name))
		}
	}
	sort.Strings(d.Capabilities)
	for _, k := range []struct{ name, sent, rcvd string }{{"Open", "opensSent", "opensRecv"}, {"Update", "updatesSent", "updatesRecv"}, {"Keepalive", "keepalivesSent", "keepalivesRecv"},
		{"Notification", "notificationsSent", "notificationsRecv"}, {"Route refresh", "routeRefreshSent", "routeRefreshRecv"}, {"Total", "totalSent", "totalRecv"}} {
		d.Messages = append(d.Messages, control.BGPMessages{Kind: k.name, Sent: n.Msgs[k.sent], Received: n.Msgs[k.rcvd]})
	}
	for _, f := range []struct{ key, name string }{{"ipv4Unicast", "IPv4 Unicast"}, {"ipv6Unicast", "IPv6 Unicast"}} {
		if af, ok := n.AF[f.key]; ok {
			d.Families = append(d.Families, control.BGPPeerFamily{Family: f.name, Accepted: af.Accepted, Sent: af.Sent})
		}
	}
	for _, k := range []struct{ key, name string }{{"inboundFiltered", "Filtered by inbound policy"}, {"aspathLoop", "Dropped: AS path loop"}, {"originatorLoop", "Dropped: originator loop"},
		{"clusterLoop", "Dropped: cluster loop"}, {"invalidNextHop", "Dropped: invalid next hop"}, {"withdrawn", "Withdrawn"}, {"attributesDiscarded", "Attributes discarded"}} {
		d.Dropped4 = append(d.Dropped4, control.BGPCount{What: k.name, N: n.Prefix[k.key]})
	}
	return d
}

func mustAddr(s string) netip.Addr {
	a, _ := netip.ParseAddr(s)
	return a
}

// capName writes the routing daemon's camel-case name of a capability in
// words: "extendedNexthop" becomes "extended nexthop".
func capName(s string) string {
	var b strings.Builder
	for i, r := range s {
		if r >= 'A' && r <= 'Z' && i > 0 {
			b.WriteByte(' ')
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

func capWord(s string) string {
	switch s {
	case "advertisedAndReceived":
		return "advertised and received"
	case "advertised":
		return "advertised only"
	case "received":
		return "received only"
	}
	return capName(s)
}

// BGPClear acts on the session with one neighbor in force (D228): what is
// platform.BGPClearIn, BGPClearOut or BGPClearSession.
func (e *Engine) BGPClear(ctx context.Context, c *config.Config, vr, neighbor, what string) error {
	v := c.VR(vr)
	if v == nil || v.BGP == nil || !v.BGP.IsEnabled() {
		return fmt.Errorf("BGP is not running in %s", vr)
	}
	if what != platform.BGPClearIn && what != platform.BGPClearOut && what != platform.BGPClearSession {
		return fmt.Errorf("%q is not something to do with a BGP session", what)
	}
	addr, err := netip.ParseAddr(neighbor)
	if err != nil {
		return fmt.Errorf("%s is not an address", neighbor)
	}
	for i := range v.BGP.Neighbors {
		n := &v.BGP.Neighbors[i]
		if a, e2 := netip.ParseAddr(n.Address); e2 == nil && a == addr {
			if !n.IsEnabled() {
				return fmt.Errorf("neighbor %s is disabled", neighbor)
			}
			num, _ := config.VRNumber(v.Name)
			return e.P.BGPClear(ctx, e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: num}), addr, what)
		}
	}
	return fmt.Errorf("%s is not a BGP neighbor of %s", neighbor, vr)
}
