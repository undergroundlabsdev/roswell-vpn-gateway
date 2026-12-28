// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"roswell-vpn-gateway/internal/bgpopt"
	"sort"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// Iface is a labelled interface as the API carries it.
type Iface struct {
	Label         string   `json:"label"`
	VirtualRouter string   `json:"virtual_router"`
	Addresses     []string `json:"addresses"`
	Gateways      []string `json:"gateways"`
	MTU           int      `json:"mtu"`
	Comment       string   `json:"comment"`
	// Tags, when sent, replace the interface's tags; left out, the tags it
	// has stay (D203).
	Tags []string `json:"tags"`
}

// BGP is the BGP instance of a Virtual Router. A neighbor's password is
// write-only: it is shown as a placeholder, and the placeholder sent back
// keeps the password there is.
type BGP struct {
	// Enabled false: configured and not running. Left out of a request:
	// enabled.
	Enabled      *bool      `json:"enabled"`
	ASN          uint32     `json:"asn"`
	RouterID     string     `json:"router_id"`
	Networks     []BGPEntry `json:"networks"`
	Aggregates   []BGPEntry `json:"aggregates"`
	Redistribute []string   `json:"redistribute"`
	// RedistributeMaps names a route map per redistributed origin,
	// RedistributeMetrics a metric.
	RedistributeMaps    map[string]string `json:"redistribute_route_maps"`
	RedistributeMetrics map[string]uint32 `json:"redistribute_metrics"`
	bgpopt.Instance
	// Options, IPv4 and IPv6 are the further settings of the table in
	// package bgpopt (D211), by key.
	Options   map[string]any `json:"options"`
	IPv4      map[string]any `json:"ipv4"`
	IPv6      map[string]any `json:"ipv6"`
	Neighbors []BGPNeighbor  `json:"neighbors"`
}

// BGPEntry is an announced network or an aggregate.
type BGPEntry struct {
	Prefix  string         `json:"prefix"`
	Enabled bool           `json:"enabled"`
	Options map[string]any `json:"options"`
}

// UnmarshalJSON also takes the prefix alone, as a string: enabled, with
// no settings.
func (e *BGPEntry) UnmarshalJSON(data []byte) error {
	if len(data) > 0 && data[0] == '"' {
		e.Enabled, e.Options = true, nil
		return json.Unmarshal(data, &e.Prefix)
	}
	var in struct {
		Prefix  string         `json:"prefix"`
		Enabled *bool          `json:"enabled"`
		Options map[string]any `json:"options"`
	}
	if err := json.Unmarshal(data, &in); err != nil {
		return err
	}
	e.Prefix, e.Options, e.Enabled = in.Prefix, in.Options, in.Enabled == nil || *in.Enabled
	return nil
}

// BGPPeer is what a neighbor and a peer group both have.
type BGPPeer struct {
	RemoteAS     uint32 `json:"remote_as"`
	Description  string `json:"description"`
	Enabled      bool   `json:"enabled"`
	BFD          bool   `json:"bfd"`
	Password     string `json:"password"`
	Multihop     int    `json:"multihop"`
	UpdateSource string `json:"update_source"`
	Keepalive    int    `json:"keepalive"`
	Hold         int    `json:"hold"`
	bgpopt.Neighbor
	Options map[string]any `json:"options"`
	IPv4    map[string]any `json:"ipv4"`
	IPv6    map[string]any `json:"ipv6"`
}

// BGPPeerProfile is a named set of settings for BGP neighbors, of the
// whole gateway. UsedBy is read only.
type BGPPeerProfile struct {
	Name    string `json:"name"`
	Comment string `json:"comment"`
	BGPPeer
	UsedBy []string `json:"used_by"`
}

// BFDProfile is a named set of BFD timers. UsedBy is read only.
type BFDProfile struct {
	Name    string         `json:"name"`
	Comment string         `json:"comment"`
	Options map[string]any `json:"options"`
	UsedBy  []string       `json:"used_by"`
	// Builtin: it comes with the product and cannot be changed.
	Builtin bool `json:"builtin"`
}

// BGPNeighbor is one BGP session.
type BGPNeighbor struct {
	Address string `json:"address"`
	Profile string `json:"peer_profile"`
	BGPPeer
}

func setOut(s bgpopt.Set) map[string]any {
	if s == nil {
		return map[string]any{}
	}
	return s
}

func peerOut(n *config.BGPPeer) BGPPeer {
	pw := ""
	if n.Password != "" {
		pw = config.Redacted
	}
	return BGPPeer{RemoteAS: n.RemoteAS, Description: n.Description, Enabled: n.IsEnabled(), BFD: n.BFD, Password: pw, Multihop: n.Multihop,
		UpdateSource: n.UpdateSource, Keepalive: n.Keepalive, Hold: n.Hold, Neighbor: n.Neighbor,
		Options: setOut(n.Opt()), IPv4: setOut(n.Family(config.FamilyIPv4)), IPv6: setOut(n.Family(config.FamilyIPv6))}
}

// cleaner turns the settings of a request into Sets and gathers what is
// wrong with them.
type cleaner struct{ bad []string }

func (c *cleaner) set(at string, scope bgpopt.Scope, in map[string]any) bgpopt.Set {
	s, bad := bgpopt.Clean(scope, in)
	for _, b := range bad {
		c.bad = append(c.bad, at+": "+b)
	}
	return s
}

func (c *cleaner) peer(at string, n BGPPeer) config.BGPPeer {
	out := config.BGPPeer{RemoteAS: n.RemoteAS, Description: n.Description, BFD: n.BFD, Password: n.Password, Multihop: n.Multihop,
		UpdateSource: n.UpdateSource, Keepalive: n.Keepalive, Hold: n.Hold, Neighbor: n.Neighbor,
		Options: bgpopt.PeerSet(c.set(at, bgpopt.ScopePeer, n.Options)),
		IPv4:    bgpopt.PeerAFSet(c.set(at+", IPv4", bgpopt.ScopePeerAF, n.IPv4)),
		IPv6:    bgpopt.PeerAFSet(c.set(at+", IPv6", bgpopt.ScopePeerAF, n.IPv6))}
	if !n.Enabled {
		off := false
		out.Enabled = &off
	}
	return out
}

// bgpOut is the BGP of a Virtual Router as the API gives it.
func bgpOut(g *config.BGP) *BGP {
	on := g.IsEnabled()
	out := &BGP{Enabled: &on, ASN: g.ASN, RouterID: g.RouterID, Networks: []BGPEntry{}, Aggregates: []BGPEntry{}, Redistribute: list(g.Redistribute),
		RedistributeMaps: maps(g.RedistributeMaps), RedistributeMetrics: g.RedistributeMetrics, Instance: g.Instance,
		Options: setOut(bgpopt.Set(g.Options)), IPv4: setOut(bgpopt.Set(g.IPv4)), IPv6: setOut(bgpopt.Set(g.IPv6)),
		Neighbors: []BGPNeighbor{}}
	if out.RedistributeMetrics == nil {
		out.RedistributeMetrics = map[string]uint32{}
	}
	for _, n := range g.Networks {
		out.Networks = append(out.Networks, BGPEntry{n.Prefix, !n.Disabled, setOut(n.Options)})
	}
	for _, n := range g.Aggregates {
		out.Aggregates = append(out.Aggregates, BGPEntry{n.Prefix, !n.Disabled, setOut(n.Options)})
	}
	for i := range g.Neighbors {
		n := &g.Neighbors[i]
		out.Neighbors = append(out.Neighbors, BGPNeighbor{n.Address, n.Profile, peerOut(&n.BGPPeer)})
	}
	return out
}

// bgpIn is the reverse, with what is wrong with the settings.
func bgpIn(vr string, g *BGP) (*config.BGP, []string) {
	c := &cleaner{}
	at := "Virtual Router " + vr + ", BGP"
	out := &config.BGP{ASN: g.ASN, RouterID: g.RouterID, Redistribute: g.Redistribute, RedistributeMaps: named(g.RedistributeMaps), Instance: g.Instance,
		Options: bgpopt.InstanceSet(c.set(at, bgpopt.ScopeInstance, g.Options)),
		IPv4:    bgpopt.InstanceAFSet(c.set(at+", IPv4", bgpopt.ScopeInstanceAF, g.IPv4)),
		IPv6:    bgpopt.InstanceAFSet(c.set(at+", IPv6", bgpopt.ScopeInstanceAF, g.IPv6))}
	if len(g.RedistributeMetrics) > 0 {
		out.RedistributeMetrics = g.RedistributeMetrics
	}
	if g.Enabled != nil && !*g.Enabled {
		off := false
		out.Enabled = &off
	}
	for _, n := range g.Networks {
		out.Networks = append(out.Networks, config.BGPNetwork{Prefix: n.Prefix, Disabled: !n.Enabled, Options: c.set(at+" network "+n.Prefix, bgpopt.ScopeNetwork, n.Options)})
	}
	for _, n := range g.Aggregates {
		out.Aggregates = append(out.Aggregates, config.BGPAggregate{Prefix: n.Prefix, Disabled: !n.Enabled, Options: c.set(at+" aggregate "+n.Prefix, bgpopt.ScopeAggregate, n.Options)})
	}
	for _, nb := range g.Neighbors {
		id := nb.Address
		out.Neighbors = append(out.Neighbors, config.BGPNeighbor{Address: nb.Address, Profile: nb.Profile,
			BGPPeer: c.peer(at+" neighbor "+id, nb.BGPPeer)})
	}
	return out, c.bad
}

// OSPF is the OSPF instance of a Virtual Router. An interface's key is
// write-only, as a BGP password is.
type OSPF struct {
	// Enabled false: configured and not running. Left out of a request:
	// enabled.
	Enabled *bool `json:"enabled"`
	// Options are the further settings of the table in package bgpopt
	// (D225), by key; an area and an interface have theirs.
	Options          map[string]any    `json:"options"`
	RouterID         string            `json:"router_id"`
	Redistribute     []string          `json:"redistribute"`
	RedistributeMaps map[string]string `json:"redistribute_route_maps"`
	Interfaces       []OSPFInterface   `json:"interfaces"`
	Areas            []OSPFArea        `json:"areas"`
}

// OSPFArea is what is special about one area: its kind ("" for an
// ordinary area, stub, nssa) and the ranges it is summarised as.
type OSPFArea struct {
	Area      string         `json:"area"`
	Type      string         `json:"type"`
	NoSummary bool           `json:"no_summary"`
	Ranges    []string       `json:"ranges"`
	Options   map[string]any `json:"options"`
}

// OSPFInterface is one interface that speaks OSPF.
type OSPFInterface struct {
	Interface string   `json:"interface"`
	Area      string   `json:"area"`
	Families  []string `json:"address_families"`
	Cost      int      `json:"cost"`
	// Passive is the interface's own setting: true, false, or null for
	// "as the instance's Passive by Default says" (D389). IsPassive is
	// what results; it is not read.
	Passive   *bool          `json:"passive"`
	IsPassive bool           `json:"is_passive"`
	Network   string         `json:"network"`
	Hello     int            `json:"hello"`
	Dead      int            `json:"dead"`
	BFD       bool           `json:"bfd"`
	Key       string         `json:"key"`
	KeyID     int            `json:"key_id"`
	Algorithm string         `json:"algorithm"`
	Options   map[string]any `json:"options"`
}

// PrefixList is a named list of networks.
type PrefixList struct {
	Name    string        `json:"name"`
	Comment string        `json:"comment"`
	Entries []PrefixEntry `json:"entries"`
	// UsedBy are the route maps that name the list.
	UsedBy []string `json:"used_by"`
}

// PrefixEntry is one line of a prefix list.
type PrefixEntry struct {
	Action string `json:"action"` // permit | deny
	Prefix string `json:"prefix"`
	GE     int    `json:"ge"`
	LE     int    `json:"le"`
}

// RouteMap is a named route policy.
type RouteMap struct {
	Name    string         `json:"name"`
	Comment string         `json:"comment"`
	Rules   []RouteMapRule `json:"rules"`
	// UsedBy says in words where the route map is applied.
	UsedBy []string `json:"used_by"`
}

// RouteMapRule is one rule of a route map. Metric is null when not set.
type RouteMapRule struct {
	Action          string   `json:"action"` // permit | deny
	PrefixList      string   `json:"match_prefix_list"`
	LocalPreference uint32   `json:"set_local_preference"`
	Metric          *uint32  `json:"set_metric"`
	Prepend         []uint32 `json:"set_as_path_prepend"`
	// For BGP routes only: the community a route must carry, the AS it
	// began in, an AS anywhere in its path (0: any).
	Community string `json:"match_community"`
	OriginAS  uint32 `json:"match_origin_as"`
	ThroughAS uint32 `json:"match_through_as"`
	// Communities put on accepted routes, beside or in place of their own.
	Communities        []string `json:"set_communities"`
	ReplaceCommunities bool     `json:"replace_communities"`
	// Options: everything further the rule matches and sets (D227).
	Options map[string]any `json:"options"`
}

// ListEntry is one line of an AS path list or a community list.
type ListEntry struct {
	Action string `json:"action"` // permit | deny
	Value  string `json:"value"`
}

// ASPathList is a named list of regular expressions over the AS path.
// UsedBy are the route maps that name it; read only.
type ASPathList struct {
	Name    string      `json:"name"`
	Comment string      `json:"comment"`
	Entries []ListEntry `json:"entries"`
	UsedBy  []string    `json:"used_by"`
}

// CommunityList is a named list of communities of one kind.
type CommunityList struct {
	Name    string      `json:"name"`
	Comment string      `json:"comment"`
	Kind    string      `json:"kind"` // standard | large | extended
	Regex   bool        `json:"regex"`
	Entries []ListEntry `json:"entries"`
	UsedBy  []string    `json:"used_by"`
}

// bgpListsOf returns the AS path lists and community lists, each with the
// route maps that name it.
func bgpListsOf(c *config.Config) ([]ASPathList, []CommunityList) {
	use := map[string][]string{}
	for _, m := range c.RouteMaps {
		seen := map[string]bool{}
		for _, r := range m.Rules {
			for _, ref := range bgpopt.Refs(bgpopt.ScopeRouteMap, bgpopt.Set(r.Options)) {
				kind := "c "
				if ref[0] == bgpopt.RefASPath {
					kind = "a "
				} else if ref[0] != bgpopt.RefCommunity && ref[0] != bgpopt.RefLargeCommunity && ref[0] != bgpopt.RefExtCommunity {
					continue
				}
				if k := kind + ref[1]; !seen[k] {
					seen[k], use[k] = true, append(use[k], m.Name)
				}
			}
		}
	}
	out := func(in []config.ListEntry) []ListEntry {
		l := []ListEntry{}
		for _, e := range in {
			l = append(l, ListEntry{action(e.Action), e.Value})
		}
		return l
	}
	paths, comms := []ASPathList{}, []CommunityList{}
	for _, l := range c.ASPathLists {
		paths = append(paths, ASPathList{Name: l.Name, Comment: l.Comment, Entries: out(l.Entries), UsedBy: list(use["a "+l.Name])})
	}
	for _, l := range c.CommunityLists {
		comms = append(comms, CommunityList{Name: l.Name, Comment: l.Comment, Kind: l.KindOf(), Regex: l.Regex, Entries: out(l.Entries), UsedBy: list(use["c "+l.Name])})
	}
	return paths, comms
}

func entriesIn(in []ListEntry) []config.ListEntry {
	var out []config.ListEntry
	for _, e := range in {
		a := e.Action
		if a == config.Permit {
			a = "" // the default is not written out
		}
		out = append(out, config.ListEntry{Action: a, Value: strings.Join(strings.Fields(e.Value), " ")})
	}
	return out
}

// asPathListPut adds an AS path list or replaces it.
func (s *Server) asPathListPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in ASPathList
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.ASPathList{Name: in.Name, Comment: in.Comment, Entries: entriesIn(in.Entries)}
	if old := c.ASPathList(n.Name); old != nil {
		*old = n
	} else {
		c.ASPathLists = append(c.ASPathLists, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) asPathListDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.ASPathLists[:0]
	for _, l := range c.ASPathLists {
		if l.Name != name {
			kept = append(kept, l)
		}
	}
	if len(kept) == len(c.ASPathLists) {
		fail(w, http.StatusNotFound, "not_found", "there is no AS path list with that name")
		return
	}
	c.ASPathLists = kept
	s.store(w, r, sess, c)
}

// communityListPut adds a community list or replaces it.
func (s *Server) communityListPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in CommunityList
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.CommunityList{Name: in.Name, Comment: in.Comment, Kind: in.Kind, Regex: in.Regex, Entries: entriesIn(in.Entries)}
	if n.Kind == config.CommunityStandard {
		n.Kind = ""
	}
	if old := c.CommunityList(n.Name); old != nil {
		*old = n
	} else {
		c.CommunityLists = append(c.CommunityLists, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) communityListDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.CommunityLists[:0]
	for _, l := range c.CommunityLists {
		if l.Name != name {
			kept = append(kept, l)
		}
	}
	if len(kept) == len(c.CommunityLists) {
		fail(w, http.StatusNotFound, "not_found", "there is no community list with that name")
		return
	}
	c.CommunityLists = kept
	s.store(w, r, sess, c)
}

func maps(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func action(a string) string {
	if a == config.Deny {
		return config.Deny
	}
	return config.Permit
}

// policyOf returns the prefix lists and route maps of a configuration,
// each with where it is used.
func policyOf(c *config.Config) ([]PrefixList, []RouteMap) {
	lists, rmaps := []PrefixList{}, []RouteMap{}
	listUse, mapUse := map[string][]string{}, map[string][]string{}
	// useList notes that who names a prefix list, one time for each.
	useList := func(name, who string) {
		if name != "" && !has(listUse[name], who) {
			listUse[name] = append(listUse[name], who)
		}
	}
	for _, m := range c.RouteMaps {
		for _, r := range m.Rules {
			useList(r.PrefixList, "route map "+m.Name)
		}
	}
	// A BGP neighbor or peer profile names prefix lists for the routes of
	// a family, in or out (D389).
	peerLists := func(who string, p *config.BGPPeer) {
		for _, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
			set := p.Family(fam)
			for _, o := range bgpopt.Options(bgpopt.ScopePeerAF) {
				if o.Ref != bgpopt.RefPrefixList || !set.Has(o.Key) {
					continue
				}
				way := ""
				switch {
				case strings.HasSuffix(o.Key, "_in"):
					way = " in"
				case strings.HasSuffix(o.Key, "_out"):
					way = " out"
				}
				useList(set.Str(o.Key), who+", "+fam+" routes"+way)
			}
		}
	}
	for i := range c.BGPPeerProfiles {
		peerLists("BGP peer profile "+c.BGPPeerProfiles[i].Name, &c.BGPPeerProfiles[i].BGPPeer)
	}
	for _, v := range c.VirtualRouters {
		if v.BGP != nil {
			for i := range v.BGP.Neighbors {
				peerLists(v.Name+": BGP neighbor "+v.BGP.Neighbors[i].ID(), &v.BGP.Neighbors[i].BGPPeer)
			}
		}
		// An OSPF area and an OSPF interface name prefix lists too.
		if v.OSPF != nil {
			for _, a := range v.OSPF.Areas {
				for _, ref := range bgpopt.Refs(bgpopt.ScopeOSPFArea, bgpopt.Set(a.Options)) {
					if ref[0] == bgpopt.RefPrefixList {
						useList(ref[1], v.Name+": OSPF area "+a.Area)
					}
				}
			}
			for _, oi := range v.OSPF.Interfaces {
				for _, ref := range bgpopt.Refs(bgpopt.ScopeOSPFIf, bgpopt.Set(oi.Options)) {
					if ref[0] == bgpopt.RefPrefixList {
						useList(ref[1], v.Name+": OSPF on "+oi.Interface)
					}
				}
			}
		}
	}
	for _, v := range c.VirtualRouters {
		red := func(proto string, maps map[string]string) {
			for _, what := range []string{"connected", "static", "ospf", "bgp"} {
				if name := maps[what]; name != "" {
					mapUse[name] = append(mapUse[name], v.Name+": "+what+" routes announced by "+proto)
				}
			}
		}
		if v.BGP != nil {
			red("BGP", v.BGP.RedistributeMaps)
			use := func(who string, p *config.BGPPeer) {
				for _, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
					seen := map[string]bool{}
					for _, r := range bgpopt.Refs(bgpopt.ScopePeerAF, p.Family(fam)) {
						if r[0] == bgpopt.RefRouteMap && !seen[r[1]] {
							seen[r[1]] = true
							mapUse[r[1]] = append(mapUse[r[1]], v.Name+": "+fam+" routes of "+who)
						}
					}
				}
			}
			for i := range v.BGP.Neighbors {
				use(v.BGP.Neighbors[i].ID(), &v.BGP.Neighbors[i].BGPPeer)
			}
		}
		if v.OSPF != nil {
			red("OSPF", v.OSPF.RedistributeMaps)
		}
	}
	// A peer profile names route maps for the neighbors that use it, and a
	// rule may call another route map (D227).
	for i := range c.BGPPeerProfiles {
		g := &c.BGPPeerProfiles[i]
		for _, fam := range []string{config.FamilyIPv4, config.FamilyIPv6} {
			seen := map[string]bool{}
			for _, r := range bgpopt.Refs(bgpopt.ScopePeerAF, g.Family(fam)) {
				if r[0] == bgpopt.RefRouteMap && !seen[r[1]] {
					seen[r[1]] = true
					mapUse[r[1]] = append(mapUse[r[1]], "BGP peer profile "+g.Name+": "+fam+" routes")
				}
			}
		}
	}
	for _, m := range c.RouteMaps {
		seen := map[string]bool{}
		for _, r := range m.Rules {
			for _, ref := range bgpopt.Refs(bgpopt.ScopeRouteMap, bgpopt.Set(r.Options)) {
				switch {
				case ref[0] == bgpopt.RefRouteMap && !seen[ref[1]]:
					seen[ref[1]] = true
					mapUse[ref[1]] = append(mapUse[ref[1]], "called by route map "+m.Name)
				case ref[0] == bgpopt.RefPrefixList:
					useList(ref[1], "route map "+m.Name)
				}
			}
		}
	}
	for _, l := range c.PrefixLists {
		pl := PrefixList{Name: l.Name, Comment: l.Comment, Entries: []PrefixEntry{}, UsedBy: list(listUse[l.Name])}
		for _, e := range l.Entries {
			pl.Entries = append(pl.Entries, PrefixEntry{action(e.Action), e.Prefix, e.GE, e.LE})
		}
		lists = append(lists, pl)
	}
	for _, m := range c.RouteMaps {
		rm := RouteMap{Name: m.Name, Comment: m.Comment, Rules: []RouteMapRule{}, UsedBy: list(mapUse[m.Name])}
		for _, r := range m.Rules {
			pre := r.Prepend
			if pre == nil {
				pre = []uint32{}
			}
			rm.Rules = append(rm.Rules, RouteMapRule{action(r.Action), r.PrefixList, r.LocalPreference, r.Metric, pre,
				r.Community, r.OriginAS, r.ThroughAS, list(r.Communities), r.ReplaceCommunities, setOut(bgpopt.Set(r.Options))})
		}
		rmaps = append(rmaps, rm)
	}
	return lists, rmaps
}

// prefixListPut adds a prefix list or replaces its entries.
func (s *Server) prefixListPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in PrefixList
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.PrefixList{Name: in.Name, Comment: in.Comment}
	for _, e := range in.Entries {
		a := e.Action
		if a == config.Permit {
			a = "" // the default is not written out
		}
		n.Entries = append(n.Entries, config.PrefixEntry{Action: a, Prefix: e.Prefix, GE: e.GE, LE: e.LE})
	}
	if old := c.PrefixList(n.Name); old != nil {
		*old = n
	} else {
		c.PrefixLists = append(c.PrefixLists, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) prefixListDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.PrefixLists[:0]
	for _, l := range c.PrefixLists {
		if l.Name != name {
			kept = append(kept, l)
		}
	}
	if len(kept) == len(c.PrefixLists) {
		fail(w, http.StatusNotFound, "not_found", "there is no prefix list with that name")
		return
	}
	c.PrefixLists = kept
	s.store(w, r, sess, c)
}

// routeMapPut adds a route map or replaces its rules.
func (s *Server) routeMapPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in RouteMap
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.RouteMap{Name: in.Name, Comment: in.Comment}
	cl := &cleaner{}
	for i, ru := range in.Rules {
		a := ru.Action
		if a == config.Permit {
			a = ""
		}
		n.Rules = append(n.Rules, config.RouteMapRule{Action: a, PrefixList: ru.PrefixList, LocalPreference: ru.LocalPreference,
			Metric: ru.Metric, Prepend: ru.Prepend, Community: ru.Community, OriginAS: ru.OriginAS, ThroughAS: ru.ThroughAS,
			Communities: ru.Communities, ReplaceCommunities: ru.ReplaceCommunities,
			Options: bgpopt.RouteMapSet(cl.set(fmt.Sprintf("Route map %s, rule %d", in.Name, i+1), bgpopt.ScopeRouteMap, ru.Options))})
	}
	if len(cl.bad) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": cl.bad})
		return
	}
	if old := c.RouteMap(n.Name); old != nil {
		*old = n
	} else {
		c.RouteMaps = append(c.RouteMaps, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) routeMapDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.RouteMaps[:0]
	for _, m := range c.RouteMaps {
		if m.Name != name {
			kept = append(kept, m)
		}
	}
	if len(kept) == len(c.RouteMaps) {
		fail(w, http.StatusNotFound, "not_found", "there is no route map with that name")
		return
	}
	c.RouteMaps = kept
	s.store(w, r, sess, c)
}

// NAT is a NAT rule. It belongs to a VPN Connection and applies on that
// VPN's Tunnel Interface (D164): Interface and VPN say where, and are read
// only.
type NAT struct {
	Name      string `json:"name"`
	Type      string `json:"type"` // static | port
	Interface string `json:"interface"`
	Side      string `json:"side"` // local | peer
	Real      string `json:"real"`
	SeenAs    string `json:"seen_as"`
	Comment   string `json:"comment"`
	VPN       string `json:"vpn"`
}

// Route is a static route of a Virtual Router.
type Route struct {
	Destination string `json:"destination"`
	NextHop     string `json:"next_hop"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
	Comment     string `json:"comment"`
}

// VRouter is a Virtual Router with its routes.
type VRouter struct {
	Name         string   `json:"name"`
	Comment      string   `json:"comment"`
	Tags         []string `json:"tags"` // as on an interface
	StaticRoutes []Route  `json:"static_routes"`
	NAT          []NAT    `json:"nat"`
	// TunnelNAT lists, read only, the NAT rules of the VPN Connections
	// whose Tunnel Interface is in this Virtual Router. NAT holds only
	// rules of before D164 that could not be moved to a VPN Connection;
	// they can be sent back fewer, to remove them.
	TunnelNAT []NAT `json:"tunnel_nat"`
	BGP       *BGP  `json:"bgp"`
	OSPF      *OSPF `json:"ospf"`
	// Interfaces are the labels a route of this Virtual Router may leave
	// through: its Inside interfaces, Tunnel Interfaces and loopbacks.
	Interfaces []string `json:"interfaces"`
	// OtherMembers says, read only, what the routing of this Virtual
	// Router has different on each other gateway of the configuration
	// (D393): the routing is each gateway's own (D24), so it drifts apart.
	OtherMembers []config.MemberRouting `json:"other_members"`
}

// Loop is a loopback interface.
type Loop struct {
	Label         string   `json:"label"`
	ID            uint32   `json:"id"`
	VirtualRouter string   `json:"virtual_router"`
	Addresses     []string `json:"addresses"`
	Comment       string   `json:"comment"`
	Tags          []string `json:"tags"` // as on an interface
}

// named drops the origins with no route map, so that an empty choice
// writes nothing.
func named(m map[string]string) map[string]string {
	var out map[string]string
	for k, v := range m {
		if v != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[k] = v
		}
	}
	return out
}

func list(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// networkGet returns the interfaces, Virtual Routers and loopbacks of the
// candidate, and the labels assigned on this gateway.
func (s *Server) networkGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	ports := s.ask(w, control.Request{Op: control.OpPorts})
	if ports == nil {
		return
	}
	assigned := []string{}
	for _, p := range ports.Ports {
		if p.Label != "" && p.Label != "Mgmt" {
			assigned = append(assigned, p.Label)
		}
	}
	sort.Strings(assigned)

	ifaces := []Iface{}
	for _, in := range c.Interfaces {
		ifaces = append(ifaces, Iface{Label: in.Label, VirtualRouter: in.VirtualRouter, Addresses: list(in.Addresses),
			Gateways: list(in.Gateways), MTU: in.MTU, Comment: in.Comment, Tags: list(in.Tags)})
	}
	vrs := []VRouter{}
	for _, v := range c.VirtualRouters {
		vr := VRouter{Name: v.Name, Comment: v.Comment, Tags: list(v.Tags), StaticRoutes: []Route{}, NAT: []NAT{}, Interfaces: []string{}}
		if o := v.OSPF; o != nil {
			on := o.IsEnabled()
			vr.OSPF = &OSPF{Enabled: &on, Options: setOut(bgpopt.Set(o.Options)), RouterID: o.RouterID, Redistribute: list(o.Redistribute), RedistributeMaps: maps(o.RedistributeMaps), Interfaces: []OSPFInterface{}, Areas: []OSPFArea{}}
			for _, a := range o.Areas {
				vr.OSPF.Areas = append(vr.OSPF.Areas, OSPFArea{a.Area, a.Type, a.NoSummary, list(a.Ranges), setOut(bgpopt.Set(a.Options))})
			}
			for _, oi := range o.Interfaces {
				key := ""
				if oi.Key != "" {
					key = config.Redacted
				}
				fams := oi.Families
				if len(fams) == 0 {
					fams = []string{config.FamilyIPv4}
				}
				vr.OSPF.Interfaces = append(vr.OSPF.Interfaces, OSPFInterface{oi.Interface, oi.Area, fams, oi.Cost, oi.Passive, o.IsPassive(oi), oi.Network,
					oi.Hello, oi.Dead, oi.BFD, key, oi.KeyID, oi.Algorithm, setOut(bgpopt.Set(oi.Options))})
			}
		}
		if g := v.BGP; g != nil {
			vr.BGP = bgpOut(g)
		}
		for _, n := range v.NAT {
			vr.NAT = append(vr.NAT, NAT{n.Name, n.Type, n.Interface, n.NATSide(), n.Real, n.SeenAs, n.Comment, ""})
		}
		vr.TunnelNAT = []NAT{}
		for _, pn := range c.NATOf(v.Name) {
			vr.TunnelNAT = append(vr.TunnelNAT, NAT{pn.Name, pn.Type, pn.Interface, pn.NATSide(), pn.Real, pn.SeenAs, pn.Comment, pn.VPN})
		}
		for _, r := range v.StaticRoutes {
			vr.StaticRoutes = append(vr.StaticRoutes, Route{r.Destination, r.NextHop, r.Gateway, r.Interface, r.Metric, r.Comment})
		}
		vr.OtherMembers = c.RoutingOfOthers(v.Name)
		if vr.OtherMembers == nil {
			vr.OtherMembers = []config.MemberRouting{}
		}
		for _, in := range c.Interfaces {
			if in.VirtualRouter == v.Name {
				vr.Interfaces = append(vr.Interfaces, in.Label)
			}
		}
		for _, t := range c.TunnelInterfaces {
			if t.VirtualRouter == v.Name {
				vr.Interfaces = append(vr.Interfaces, t.Label())
			}
		}
		vrs = append(vrs, vr)
	}
	loops := []Loop{}
	for _, l := range c.Loopbacks {
		loops = append(loops, Loop{Label: l.Label(), ID: l.ID, VirtualRouter: l.VirtualRouter, Addresses: list(l.Addresses), Comment: l.Comment, Tags: list(l.Tags)})
	}
	lists, rmaps := policyOf(c)
	asPaths, communities := bgpListsOf(c)
	_, tagsOf := objectsOf(c)
	peerProfiles, bfdProfiles := profilesOut(c)
	reply(w, http.StatusOK, map[string]any{"interfaces": ifaces, "virtual_routers": vrs, "loopbacks": loops, "bgp_peer_profiles": peerProfiles, "bfd_profiles": bfdProfiles,
		"prefix_lists": lists, "route_maps": rmaps, "as_path_lists": asPaths, "community_lists": communities, "assigned_labels": assigned, "pending": pending, "tags": tagsOf})
}

func (s *Server) ifacePut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in Iface
	if !read(w, r, &in) {
		return
	}
	if in.Label != r.PathValue("label") {
		fail(w, http.StatusBadRequest, "bad_request", "the label in the address and the label in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.Interface{Label: in.Label, VirtualRouter: in.VirtualRouter, Addresses: in.Addresses, Gateways: in.Gateways, MTU: in.MTU, Comment: in.Comment, Tags: in.Tags}
	// An Outside interface has no Virtual Router of the admin's choosing.
	if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside {
		n.VirtualRouter = ""
	}
	replaced := false
	for i := range c.Interfaces {
		if c.Interfaces[i].Label == n.Label {
			if in.Tags == nil {
				n.Tags = c.Interfaces[i].Tags
			}
			c.Interfaces[i], replaced = n, true
		}
	}
	if !replaced {
		c.Interfaces = append(c.Interfaces, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) ifaceDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	label, kept := r.PathValue("label"), c.Interfaces[:0]
	for _, in := range c.Interfaces {
		if in.Label != label {
			kept = append(kept, in)
		}
	}
	if len(kept) == len(c.Interfaces) {
		fail(w, http.StatusNotFound, "not_found", "no interface with that label is configured")
		return
	}
	c.Interfaces = kept
	// Deleted with its label: the label is freed by the commit that puts
	// the deletion in force (D194).
	if r.URL.Query().Get("clear_label") == "1" {
		if resp, err := s.Backend(control.Request{Op: control.OpLabel, Sub: "after-commit", Label: label}); err != nil || resp.Error != "" {
			fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
			return
		}
	}
	s.store(w, r, sess, c)
}

// vrPut adds a Virtual Router or replaces its comment, static routes and
// NAT rules.
// vrCopyRouting gives the BGP or the OSPF of a Virtual Router the settings
// and the redistribution that another gateway of the configuration has
// (D393). What is each gateway's own stays: the router ID, the networks
// and the neighbors of BGP, the interfaces of OSPF.
func (s *Server) vrCopyRouting(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in struct {
		What string `json:"what"` // bgp | ospf
		From string `json:"from"` // the UUID of the other gateway
	}
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	if err := c.CopyRoutingFrom(r.PathValue("name"), in.What, in.From); err != nil {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": []string{err.Error()}})
		return
	}
	s.store(w, r, sess, c)
}

func (s *Server) vrPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in VRouter
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.VirtualRouter{Name: in.Name, Comment: in.Comment, Tags: in.Tags}
	for _, rt := range in.StaticRoutes {
		n.StaticRoutes = append(n.StaticRoutes, config.StaticRoute{Destination: rt.Destination, NextHop: rt.NextHop,
			Gateway: rt.Gateway, Interface: rt.Interface, Metric: rt.Metric, Comment: rt.Comment})
	}
	for _, r := range in.NAT {
		side := r.Side
		if side == config.NATLocal {
			side = "" // the default is not written out
		}
		n.NAT = append(n.NAT, config.NATRule{Name: r.Name, Type: r.Type, Interface: r.Interface, Side: side, Real: r.Real, SeenAs: r.SeenAs, Comment: r.Comment})
	}
	if o := in.OSPF; o != nil {
		oc := &cleaner{}
		at := "Virtual Router " + n.Name + ", OSPF"
		n.OSPF = &config.OSPF{RouterID: o.RouterID, Redistribute: o.Redistribute, RedistributeMaps: named(o.RedistributeMaps),
			Options: bgpopt.OSPFSet(oc.set(at, bgpopt.ScopeOSPF, o.Options))}
		if o.Enabled != nil && !*o.Enabled {
			off := false
			n.OSPF.Enabled = &off
		}
		for _, a := range o.Areas {
			n.OSPF.Areas = append(n.OSPF.Areas, config.OSPFArea{Area: a.Area, Type: a.Type, NoSummary: a.NoSummary, Ranges: a.Ranges,
				Options: bgpopt.OSPFAreaSet(oc.set(at+" area "+a.Area, bgpopt.ScopeOSPFArea, a.Options))})
		}
		for _, oi := range o.Interfaces {
			n.OSPF.Interfaces = append(n.OSPF.Interfaces, config.OSPFInterface{Interface: oi.Interface, Area: oi.Area, Families: oi.Families,
				Cost: oi.Cost, Passive: oi.Passive, Network: oi.Network, Hello: oi.Hello, Dead: oi.Dead, BFD: oi.BFD,
				Key: oi.Key, KeyID: oi.KeyID, Algorithm: oi.Algorithm,
				Options: bgpopt.OSPFIfSet(oc.set(at+" on "+oi.Interface, bgpopt.ScopeOSPFIf, oi.Options))})
		}
		if len(oc.bad) > 0 {
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": oc.bad})
			return
		}
	}
	if g := in.BGP; g != nil {
		var bad []string
		if n.BGP, bad = bgpIn(n.Name, g); len(bad) > 0 {
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": bad})
			return
		}
	}
	if n.BGP != nil || n.OSPF != nil {
		// Passwords and keys left as the placeholder keep their present value.
		one := &config.Config{VirtualRouters: []config.VirtualRouter{n}}
		c.Typed = one.SecretTyped()
		run, _, ok := s.load(w, sess, "running")
		if !ok {
			return
		}
		if missing := one.RestoreSecrets(c, run); len(missing) > 0 {
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": missing})
			return
		}
		n = one.VirtualRouters[0]
	}
	replaced := false
	for i := range c.VirtualRouters {
		if c.VirtualRouters[i].Name == n.Name {
			if in.Tags == nil {
				n.Tags = c.VirtualRouters[i].Tags
			}
			c.VirtualRouters[i], replaced = n, true
		}
	}
	if !replaced {
		c.VirtualRouters = append(c.VirtualRouters, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) vrDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.VirtualRouters[:0]
	for _, v := range c.VirtualRouters {
		if v.Name != name {
			kept = append(kept, v)
		}
	}
	if len(kept) == len(c.VirtualRouters) {
		fail(w, http.StatusNotFound, "not_found", "there is no Virtual Router with that name")
		return
	}
	c.VirtualRouters = kept
	s.store(w, r, sess, c)
}

func (s *Server) loopPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the loopback ID must be a number")
		return
	}
	var in Loop
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.Loopback{ID: uint32(id), VirtualRouter: in.VirtualRouter, Addresses: in.Addresses, Comment: in.Comment, Tags: in.Tags}
	replaced := false
	for i := range c.Loopbacks {
		if c.Loopbacks[i].ID == n.ID {
			if in.Tags == nil {
				n.Tags = c.Loopbacks[i].Tags
			}
			c.Loopbacks[i], replaced = n, true
		}
	}
	if !replaced {
		c.Loopbacks = append(c.Loopbacks, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) loopDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the loopback ID must be a number")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	kept := c.Loopbacks[:0]
	for _, l := range c.Loopbacks {
		if l.ID != uint32(id) {
			kept = append(kept, l)
		}
	}
	if len(kept) == len(c.Loopbacks) {
		fail(w, http.StatusNotFound, "not_found", "there is no loopback with that ID")
		return
	}
	c.Loopbacks = kept
	s.store(w, r, sess, c)
}

// profilesOut returns the BGP peer profiles and the BFD profiles with who
// uses them.
func profilesOut(c *config.Config) ([]BGPPeerProfile, []BFDProfile) {
	peerUse, bfdUse := map[string][]string{}, map[string][]string{}
	bfdOf := func(who string, p *config.BGPPeer) {
		if name := p.Opt().Str("bfd_profile"); name != "" {
			bfdUse[name] = append(bfdUse[name], who)
		}
	}
	for _, v := range c.VirtualRouters {
		// An OSPF interface names a BFD profile too (D389).
		if v.OSPF != nil {
			for _, oi := range v.OSPF.Interfaces {
				if name := bgpopt.Set(oi.Options).Str("bfd_profile"); name != "" {
					bfdUse[name] = append(bfdUse[name], v.Name+": OSPF on "+oi.Interface)
				}
			}
		}
		if v.BGP == nil {
			continue
		}
		for i := range v.BGP.Neighbors {
			n := &v.BGP.Neighbors[i]
			who := v.Name + ": BGP neighbor " + n.ID()
			if n.Profile != "" {
				peerUse[n.Profile] = append(peerUse[n.Profile], who)
			}
			bfdOf(who, &n.BGPPeer)
		}
	}
	peers, bfds := []BGPPeerProfile{}, []BFDProfile{}
	for i := range c.BGPPeerProfiles {
		p := &c.BGPPeerProfiles[i]
		bfdOf("BGP peer profile "+p.Name, &p.BGPPeer)
		peers = append(peers, BGPPeerProfile{Name: p.Name, Comment: p.Comment, BGPPeer: peerOut(&p.BGPPeer), UsedBy: list(peerUse[p.Name])})
	}
	for _, f := range append(append([]config.BFDProfile(nil), c.BFDProfiles...), config.BuiltinBFDProfiles()...) {
		bfds = append(bfds, BFDProfile{Name: f.Name, Comment: f.Comment, Options: setOut(bgpopt.Set(f.Options)), UsedBy: list(bfdUse[f.Name]), Builtin: f.Builtin})
	}
	return peers, bfds
}

func (s *Server) peerProfilePut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in BGPPeerProfile
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	cl := &cleaner{}
	n := config.BGPPeerProfile{Name: in.Name, Comment: in.Comment, BGPPeer: cl.peer("BGP peer profile "+in.Name, in.BGPPeer)}
	if len(cl.bad) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": cl.bad})
		return
	}
	// A password left as the placeholder keeps its present value.
	one := &config.Config{BGPPeerProfiles: []config.BGPPeerProfile{n}}
	c.Typed = one.SecretTyped()
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	if missing := one.RestoreSecrets(c, run); len(missing) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": missing})
		return
	}
	n = one.BGPPeerProfiles[0]
	if old := c.PeerProfile(n.Name); old != nil {
		*old = n
	} else {
		c.BGPPeerProfiles = append(c.BGPPeerProfiles, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) peerProfileDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.BGPPeerProfiles[:0]
	for _, p := range c.BGPPeerProfiles {
		if p.Name != name {
			kept = append(kept, p)
		}
	}
	if len(kept) == len(c.BGPPeerProfiles) {
		fail(w, http.StatusNotFound, "not_found", "there is no BGP peer profile with that name")
		return
	}
	c.BGPPeerProfiles = kept
	s.store(w, r, sess, c)
}

func (s *Server) bfdProfilePut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in BFDProfile
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	if config.IsBuiltinBFD(in.Name) {
		fail(w, http.StatusBadRequest, "bad_request", "you cannot change a built-in BFD profile. Copy it to a profile with a different name")
		return
	}
	cl := &cleaner{}
	n := config.BFDProfile{Name: in.Name, Comment: in.Comment, Options: bgpopt.BFDSet(cl.set("BFD profile "+in.Name, bgpopt.ScopeBFD, in.Options))}
	if len(cl.bad) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": cl.bad})
		return
	}
	replaced := false
	for i := range c.BFDProfiles {
		if c.BFDProfiles[i].Name == n.Name {
			c.BFDProfiles[i], replaced = n, true
		}
	}
	if !replaced {
		c.BFDProfiles = append(c.BFDProfiles, n)
	}
	s.store(w, r, sess, c)
}

func (s *Server) bfdProfileDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.BFDProfiles[:0]
	for _, f := range c.BFDProfiles {
		if f.Name != name {
			kept = append(kept, f)
		}
	}
	if len(kept) == len(c.BFDProfiles) {
		fail(w, http.StatusNotFound, "not_found", "there is no BFD profile with that name")
		return
	}
	c.BFDProfiles = kept
	s.store(w, r, sess, c)
}

func has(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
