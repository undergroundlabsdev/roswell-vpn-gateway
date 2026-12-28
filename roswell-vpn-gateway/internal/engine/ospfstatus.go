// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
)

// OSPFStatus reports OSPF of one Virtual Router as the routing daemon runs
// it (D232): the neighbors, the interfaces, the routes OSPF computed and
// the link-state database, of OSPFv2 and OSPFv3 together.
func (e *Engine) OSPFStatus(ctx context.Context, c *config.Config, vr string) (*control.OSPFStatus, error) {
	v := c.VR(vr)
	if v == nil {
		return nil, fmt.Errorf("there is no Virtual Router %s", vr)
	}
	out := &control.OSPFStatus{VirtualRouter: v.Name, Instances: []control.OSPFInstance{}, Areas: []control.OSPFAreaStatus{}, Neighbors: []control.OSPFPeer{},
		Interfaces: []control.OSPFIfStatus{}, Routes: []control.OSPFRoute{}, LSAs: []control.OSPFLSA{}}
	if v.OSPF == nil || !v.OSPF.IsEnabled() {
		return out, nil
	}
	out.Running = true
	num, _ := config.VRNumber(v.Name)
	inst := e.P.InstanceName(platform.Instance{Kind: platform.VPN, Number: num})
	ask := func(v3 bool, what string, into any) bool {
		text, _ := e.P.OSPFReport(ctx, inst, v3, what)
		if text == "" {
			return false
		}
		raw := json.RawMessage(text)
		// OSPFv2 puts its answer under the name of the instance.
		if !v3 {
			var keyed map[string]json.RawMessage
			if json.Unmarshal(raw, &keyed) != nil || keyed[inst] == nil {
				return false
			}
			raw = keyed[inst]
		}
		return json.Unmarshal(raw, into) == nil
	}
	ospf2(out, ask)
	ospf3(out, ask)
	// The type of an area, in the words of the area's form (D390). The
	// configuration says it where it has the area: the routing daemon's
	// report does not name a stub area that takes summaries.
	for i := range out.Areas {
		for _, a := range v.OSPF.Areas {
			id, ok := a.ID()
			if !ok || id != out.Areas[i].Area || id == "0.0.0.0" {
				continue
			}
			switch {
			case a.Type == config.AreaStub && a.NoSummary:
				out.Areas[i].Kind = "Totally stubby"
			case a.Type == config.AreaStub:
				out.Areas[i].Kind = "Stub"
			case a.Type == config.AreaNSSA && a.NoSummary:
				out.Areas[i].Kind = "Totally NSSA"
			case a.Type == config.AreaNSSA:
				out.Areas[i].Kind = "NSSA"
			}
		}
	}
	sort.SliceStable(out.Neighbors, func(i, j int) bool {
		a, b := out.Neighbors[i], out.Neighbors[j]
		if a.Interface != b.Interface {
			return a.Interface < b.Interface
		}
		return a.Version < b.Version
	})
	sort.SliceStable(out.Interfaces, func(i, j int) bool {
		a, b := out.Interfaces[i], out.Interfaces[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.Version < b.Version
	})
	sort.SliceStable(out.Routes, func(i, j int) bool {
		a, b := out.Routes[i], out.Routes[j]
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Destination < b.Destination
	})
	return out, nil
}

// ospfNeighborState puts the routing daemon's word for a neighbor's state
// into one of the gateway's three, and gives the word to show. Every report
// of OSPF neighbors uses it, so that one neighbor has one state (D389).
// role is the neighbor's part on the network: DR, Backup or BDR, DROther;
// "-" or PointToPoint on a link with two ends.
//
// On a shared network two routers that are neither the designated router
// nor its backup stay at 2-Way with each other, and that is their final
// state. With any other neighbor, and on a link with two ends, 2-Way is a
// neighbor that does not go on to Full.
func ospfNeighborState(word, role string) (state, detail string) {
	if word == "Twoway" { // OSPFv3's word
		word = "2-Way"
	}
	switch {
	case strings.HasPrefix(word, "Full"):
		return "up", word
	case word == "" || strings.HasPrefix(word, "Down"):
		return "down", word
	case word == "2-Way" && role == "DROther":
		return "up", word
	}
	return "connecting", word
}

type ospfBFD struct {
	Status string `json:"status"`
	Mult   int    `json:"detectMultiplier"`
	Rx     int    `json:"rxMinInterval"`
}

func (b *ospfBFD) text() string {
	if b == nil || b.Status == "" {
		return ""
	}
	return fmt.Sprintf("%s, %d × %d ms", strings.ToLower(b.Status), b.Mult, b.Rx)
}

func ospf2(out *control.OSPFStatus, ask func(bool, string, any) bool) {
	var top struct {
		RouterID string `json:"routerId"`
		SPFMs    int64  `json:"spfLastExecutedMsecs"`
		ASBR     string `json:"asbrRouter"`
		External int    `json:"lsaExternalCounter"`
		Areas    map[string]struct {
			Backbone   bool   `json:"backbone"`
			StubOnly   bool   `json:"stubNoSummary"` // the report names a stub area only when it takes no summaries
			NSSA       bool   `json:"nssa"`
			NSSAOnly   bool   `json:"nssaNoSummary"`
			Interfaces int    `json:"areaIfTotalCounter"`
			Full       int    `json:"nbrFullAdjacentCounter"`
			LSAs       int    `json:"lsaNumber"`
			SPF        int    `json:"spfExecutedCounter"`
			Shortcut   string `json:"shortcuttingMode"`
		} `json:"areas"`
	}
	if !ask(false, platform.OSPFInstance, &top) {
		return
	}
	out.Instances = append(out.Instances, control.OSPFInstance{Version: 2, RouterID: top.RouterID, SPFAgo: span(top.SPFMs / 1000), ASBR: top.ASBR != "", External: top.External})
	for _, name := range sortedKeys(top.Areas) {
		a := top.Areas[name]
		kind := "Normal"
		switch {
		case a.Backbone:
			kind = "Backbone"
		case a.NSSA && a.NSSAOnly:
			kind = "Totally NSSA"
		case a.NSSA:
			kind = "NSSA"
		case a.StubOnly:
			kind = "Totally stubby"
		}
		out.Areas = append(out.Areas, control.OSPFAreaStatus{Version: 2, Area: name, Kind: kind, Interfaces: a.Interfaces, Full: a.Full, LSAs: a.LSAs, SPFRuns: a.SPF})
	}
	var nb struct {
		Neighbors map[string][]struct {
			Address   string   `json:"ifaceAddress"`
			Area      string   `json:"areaId"`
			Interface string   `json:"ifaceName"`
			Priority  int      `json:"nbrPriority"`
			State     string   `json:"nbrState"`
			Role      string   `json:"role"`
			Changes   int      `json:"stateChangeCounter"`
			SinceMs   int64    `json:"lastPrgrsvChangeMsec"`
			DeadMs    int      `json:"routerDeadIntervalTimerDueMsec"`
			BFD       *ospfBFD `json:"peerBfdInfo"`
		} `json:"neighbors"`
	}
	if ask(false, platform.OSPFNeighbor, &nb) {
		for _, id := range sortedKeys(nb.Neighbors) {
			for _, n := range nb.Neighbors[id] {
				// The word after the slash is the neighbor's part on the
				// network, or "-" on a link with two ends.
				word, role, _ := strings.Cut(n.State, "/")
				state, word := ospfNeighborState(word, role)
				out.Neighbors = append(out.Neighbors, control.OSPFPeer{Version: 2, RouterID: id, Address: n.Address, Interface: n.Interface, Area: n.Area, State: state, Detail: word,
					Role: n.Role, Priority: n.Priority, DeadIn: n.DeadMs / 1000, Since: span(n.SinceMs / 1000), Changes: n.Changes, BFD: n.BFD.text()})
			}
		}
	}
	var ifs struct {
		Interfaces map[string]struct {
			Up        bool   `json:"ifUp"`
			Enabled   bool   `json:"ospfEnabled"`
			Address   string `json:"ipAddress"`
			Len       int    `json:"ipAddressPrefixlen"`
			Area      string `json:"area"`
			Network   string `json:"networkType"`
			Cost      int    `json:"cost"`
			State     string `json:"state"`
			Priority  int    `json:"priority"`
			HelloMs   int    `json:"timerMsecs"`
			Dead      int    `json:"timerDeadSecs"`
			Passive   bool   `json:"timerPassiveIface"`
			Neighbors int    `json:"nbrCount"`
			Adjacent  int    `json:"nbrAdjacentCount"`
		} `json:"interfaces"`
	}
	if ask(false, platform.OSPFInterface, &ifs) {
		for _, name := range sortedKeys(ifs.Interfaces) {
			i := ifs.Interfaces[name]
			if !i.Enabled {
				continue
			}
			addr := ""
			if i.Address != "" {
				addr = fmt.Sprintf("%s/%d", i.Address, i.Len)
			}
			out.Interfaces = append(out.Interfaces, control.OSPFIfStatus{Version: 2, Name: name, Area: i.Area, Address: addr, Up: i.Up, State: i.State, Network: networkWord(i.Network), Cost: i.Cost,
				Priority: i.Priority, Hello: i.HelloMs / 1000, Dead: i.Dead, Passive: i.Passive, Neighbors: i.Neighbors, Adjacent: i.Adjacent})
		}
	}
	// The routes: every key that is not a fact about the instance.
	var routes map[string]json.RawMessage
	if ask(false, platform.OSPFRouteTable, &routes) {
		for _, dest := range sortedKeys(routes) {
			var r struct {
				Type     string `json:"routeType"`
				Cost     int    `json:"cost"`
				Type2    int    `json:"type2cost"`
				Area     string `json:"area"`
				Router   string `json:"routerType"`
				Nexthops []struct {
					IP       string `json:"ip"`
					Via      string `json:"via"`
					Attached string `json:"directlyAttachedTo"`
				} `json:"nexthops"`
			}
			if json.Unmarshal(routes[dest], &r) != nil || r.Type == "" {
				continue
			}
			kind, cost := "intra-area", r.Cost
			switch t := strings.Join(strings.Fields(r.Type), " "); {
			case strings.HasPrefix(t, "R"):
				kind = "router"
				if r.Router != "" {
					kind = "router (" + strings.ToUpper(r.Router) + ")"
				}
			case strings.Contains(t, "E2"):
				kind, cost = "external type 2", r.Type2
			case strings.Contains(t, "E1"):
				kind = "external type 1"
			case strings.Contains(t, "IA"):
				kind = "inter-area"
			}
			if len(r.Nexthops) == 0 {
				out.Routes = append(out.Routes, control.OSPFRoute{Version: 2, Destination: dest, Kind: kind, Cost: cost, Area: r.Area})
			}
			for _, h := range r.Nexthops {
				rt := control.OSPFRoute{Version: 2, Destination: dest, Kind: kind, Cost: cost, Area: r.Area, NextHop: strings.TrimSpace(h.IP), Interface: h.Via}
				if h.Attached != "" {
					rt.Interface, rt.NextHop = h.Attached, "directly connected"
				}
				out.Routes = append(out.Routes, rt)
			}
		}
	}
	type lsa struct {
		ID      string `json:"lsId"`
		Adv     string `json:"advertisedRouter"`
		Age     int    `json:"lsaAge"`
		Seq     string `json:"sequenceNumber"`
		Links   int    `json:"numOfRouterLinks"`
		Route   string `json:"route"`
		Metric  string `json:"metricType"`
		Summary string `json:"summaryAddress"`
	}
	var db struct {
		Areas    map[string]map[string]json.RawMessage `json:"areas"`
		External []lsa                                 `json:"asExternalLinkStates"`
	}
	if ask(false, platform.OSPFDatabase, &db) {
		add := func(scope, kind string, l lsa) {
			detail := ""
			switch {
			case l.Route != "":
				detail = strings.TrimSpace(l.Route + " " + l.Metric)
			case l.Summary != "":
				detail = l.Summary
			case l.Links > 0:
				detail = fmt.Sprintf("%d links", l.Links)
			}
			out.LSAs = append(out.LSAs, control.OSPFLSA{Version: 2, Scope: scope, Kind: kind, ID: l.ID, AdvRouter: l.Adv, Age: l.Age, Sequence: l.Seq, Detail: detail})
		}
		for _, area := range sortedKeys(db.Areas) {
			for _, k := range []struct{ key, kind string }{{"routerLinkStates", "Router"}, {"networkLinkStates", "Network"}, {"summaryLinkStates", "Summary"}, {"asbrSummaryLinkStates", "ASBR Summary"},
				{"nssaExternalLinkStates", "NSSA External"}} {
				var list []lsa
				if json.Unmarshal(db.Areas[area][k.key], &list) == nil {
					for _, l := range list {
						add(area, k.kind, l)
					}
				}
			}
		}
		for _, l := range db.External {
			add("AS", "AS External", l)
		}
	}
}

func ospf3(out *control.OSPFStatus, ask func(bool, string, any) bool) {
	var top struct {
		RouterID string `json:"routerId"`
		SPFAgo   string `json:"spfLastExecutedMsecs"`
		External int    `json:"numberOfAsScopedLsa"`
		Areas    map[string]struct {
			Stub       bool     `json:"areaIsStub"`
			NSSA       bool     `json:"areaIsNSSA"`
			LSAs       int      `json:"numberOfAreaScopedLsa"`
			Interfaces []string `json:"interfacesAttachedToArea"`
		} `json:"areas"`
	}
	if !ask(true, platform.OSPFInstance, &top) {
		return
	}
	out.Instances = append(out.Instances, control.OSPFInstance{Version: 3, RouterID: top.RouterID, SPFAgo: top.SPFAgo, External: top.External, ASBR: top.External > 0})
	full := map[string]int{}
	var nb struct {
		Neighbors []struct {
			ID        string `json:"neighborId"`
			Priority  int    `json:"priority"`
			Dead      string `json:"deadTime"`
			State     string `json:"state"`
			IfState   string `json:"ifState"`
			Duration  string `json:"duration"`
			Interface string `json:"interfaceName"`
			Area      string `json:"area"`
		} `json:"neighbors"`
	}
	if ask(true, platform.OSPFNeighbor, &nb) {
		for _, n := range nb.Neighbors {
			if strings.HasPrefix(n.State, "Full") {
				full[n.Interface]++
			}
			state, word := ospfNeighborState(n.State, n.IfState)
			out.Neighbors = append(out.Neighbors, control.OSPFPeer{Version: 3, RouterID: n.ID, Interface: n.Interface, Area: n.Area, State: state, Detail: word, Role: n.IfState,
				Priority: n.Priority, Since: n.Duration})
		}
	}
	areaFull := map[string]int{}
	var ifs map[string]struct {
		Status   string `json:"status"`
		Type     string `json:"type"`
		Attached bool   `json:"attachedToArea"`
		Area     string `json:"areaId"`
		Cost     int    `json:"cost"`
		State    string `json:"ospf6InterfaceState"`
		Priority int    `json:"priority"`
		Hello    int    `json:"timerIntervalsConfigHello"`
		Dead     int    `json:"timerIntervalsConfigDead"`
		Passive  bool   `json:"timerPassiveIface"`
		Addrs    []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"internetAddress"`
	}
	if ask(true, platform.OSPFInterface, &ifs) {
		for _, name := range sortedKeys(ifs) {
			i := ifs[name]
			if !i.Attached {
				continue
			}
			addr := ""
			for _, a := range i.Addrs {
				if a.Type == "inet6" && addr == "" {
					addr = a.Address
				}
			}
			areaFull[i.Area] += full[name]
			count := 0
			for _, n := range out.Neighbors {
				if n.Version == 3 && n.Interface == name {
					count++
				}
			}
			out.Interfaces = append(out.Interfaces, control.OSPFIfStatus{Version: 3, Name: name, Area: i.Area, Address: addr, Up: i.Status == "up", State: i.State, Network: networkWord(i.Type), Cost: i.Cost,
				Priority: i.Priority, Hello: i.Hello, Dead: i.Dead, Passive: i.Passive, Neighbors: count, Adjacent: full[name]})
		}
	}
	for _, name := range sortedKeys(top.Areas) {
		a := top.Areas[name]
		kind := "Normal"
		switch {
		case name == "0.0.0.0":
			kind = "Backbone"
		case a.NSSA:
			kind = "NSSA"
		case a.Stub:
			kind = "Stub"
		}
		out.Areas = append(out.Areas, control.OSPFAreaStatus{Version: 3, Area: name, Kind: kind, Interfaces: len(a.Interfaces), Full: areaFull[name], LSAs: a.LSAs})
	}
	var routes struct {
		Routes map[string][]struct {
			Best     bool   `json:"isBestRoute"`
			DestType string `json:"destinationType"`
			PathType string `json:"pathType"`
			Nexthops []struct {
				IP  string `json:"nextHop"`
				Via string `json:"interfaceName"`
			} `json:"nextHops"`
		} `json:"routes"`
	}
	if ask(true, platform.OSPFRouteTable, &routes) {
		kinds := map[string]string{"Intra-Area": "intra-area", "Inter-Area": "inter-area", "External-1": "external type 1", "External-2": "external type 2"}
		for _, dest := range sortedKeys(routes.Routes) {
			for _, r := range routes.Routes[dest] {
				kind := kinds[r.PathType]
				if kind == "" {
					kind = strings.ToLower(r.PathType)
				}
				if len(r.Nexthops) == 0 {
					out.Routes = append(out.Routes, control.OSPFRoute{Version: 3, Destination: dest, Kind: kind})
				}
				for _, h := range r.Nexthops {
					hop := h.IP
					if hop == "::" || hop == "" {
						hop = "directly connected"
					}
					out.Routes = append(out.Routes, control.OSPFRoute{Version: 3, Destination: dest, Kind: kind, NextHop: hop, Interface: h.Via})
				}
			}
		}
	}
	type lsa struct {
		Type    string `json:"type"`
		ID      string `json:"lsId"`
		Adv     string `json:"advRouter"`
		Age     int    `json:"age"`
		Seq     uint32 `json:"seqNum"`
		Payload string `json:"payload"`
	}
	var db struct {
		Area []struct {
			Area string `json:"areaId"`
			LSA  []lsa  `json:"lsa"`
		} `json:"areaScopedLinkStateDb"`
		Iface []struct {
			Interface string `json:"interface"`
			LSA       []lsa  `json:"lsa"`
		} `json:"interfaceScopedLinkStateDb"`
		AS []struct {
			LSA []lsa `json:"lsa"`
		} `json:"asScopedLinkStateDb"`
	}
	if ask(true, platform.OSPFDatabase, &db) {
		names := map[string]string{"Rtr": "Router", "Net": "Network", "IAP": "Inter-Area Prefix", "IAR": "Inter-Area Router", "ASE": "AS External", "NSS": "NSSA External", "Lnk": "Link", "INP": "Intra-Area Prefix"}
		add := func(scope string, list []lsa) {
			for _, l := range list {
				kind := names[l.Type]
				if kind == "" {
					kind = l.Type
				}
				out.LSAs = append(out.LSAs, control.OSPFLSA{Version: 3, Scope: scope, Kind: kind, ID: l.ID, AdvRouter: l.Adv, Age: l.Age, Sequence: fmt.Sprintf("%08x", l.Seq), Detail: l.Payload})
			}
		}
		for _, a := range db.Area {
			add(a.Area, a.LSA)
		}
		for _, i := range db.Iface {
			add(i.Interface, i.LSA)
		}
		for _, a := range db.AS {
			add("AS", a.LSA)
		}
	}
}

// networkWord writes the routing daemon's word for a network type as the
// pages do.
func networkWord(s string) string {
	switch strings.ToUpper(s) {
	case "BROADCAST":
		return "broadcast"
	case "POINTOPOINT":
		return "point-to-point"
	case "LOOPBACK":
		return "loopback"
	}
	return strings.ToLower(s)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
