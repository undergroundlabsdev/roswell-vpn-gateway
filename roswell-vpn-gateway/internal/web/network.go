// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net/http"
	"net/url"
	"roswell-vpn-gateway/internal/bgpopt"
	"sort"
	"strconv"
	"strings"
)

type netIface struct {
	Label         string   `json:"label"`
	VirtualRouter string   `json:"virtual_router"`
	Addresses     []string `json:"addresses"`
	Gateways      []string `json:"gateways"`
	MTU           int      `json:"mtu"`
	Comment       string   `json:"comment"`
	Tags          []string `json:"tags"`
}

type netRoute struct {
	Destination string `json:"destination"`
	NextHop     string `json:"next_hop"`
	Gateway     string `json:"gateway"`
	Interface   string `json:"interface"`
	Metric      int    `json:"metric"`
	Comment     string `json:"comment"`
}

type netBGP struct {
	Enabled      bool              `json:"enabled"`
	ASN          uint32            `json:"asn"`
	RouterID     string            `json:"router_id"`
	Networks     []netEntry        `json:"networks"`
	Aggregates   []netEntry        `json:"aggregates"`
	Redistribute []string          `json:"redistribute"`
	RedMaps      map[string]string `json:"redistribute_route_maps"`
	RedMetrics   map[string]uint32 `json:"redistribute_metrics"`
	bgpopt.Instance
	// The further settings of the table in package bgpopt (D211).
	Options   bgpopt.Set    `json:"options"`
	IPv4      bgpopt.Set    `json:"ipv4"`
	IPv6      bgpopt.Set    `json:"ipv6"`
	Neighbors []netNeighbor `json:"neighbors"`
}

// netEntry is an announced network or an aggregate.
type netEntry struct {
	Prefix  string     `json:"prefix"`
	Enabled bool       `json:"enabled"`
	Options bgpopt.Set `json:"options"`
}

// netPeer is what a neighbor and a peer group both have.
type netPeer struct {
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
	Options bgpopt.Set `json:"options"`
	IPv4    bgpopt.Set `json:"ipv4"`
	IPv6    bgpopt.Set `json:"ipv6"`
}

// netPeerProfile is a BGP peer profile, of the whole gateway (D214).
type netPeerProfile struct {
	Name    string `json:"name"`
	Comment string `json:"comment"`
	netPeer
	UsedBy []string `json:"used_by"`
}

// netBFD is a BFD profile.
type netBFD struct {
	Name    string     `json:"name"`
	Comment string     `json:"comment"`
	Options bgpopt.Set `json:"options"`
	UsedBy  []string   `json:"used_by"`
	Builtin bool       `json:"builtin"`
}

type netNeighbor struct {
	Address string `json:"address"`
	Profile string `json:"peer_profile"`
	netPeer

	// Live, for the page; never sent back.
	State, Class, Since string `json:"-"`
	// Detail is the state of the session as the protocol names it (D390).
	Detail         string `json:"-"`
	Received, Sent int    `json:"-"`
}

// ID is what names the neighbor: its address.
func (n netNeighbor) ID() string { return n.Address }

// Redistributes reports whether the BGP instance announces routes of a kind.
func (b *netBGP) Redistributes(what string) bool {
	for _, r := range b.Redistribute {
		if r == what {
			return true
		}
	}
	return false
}

// Up is the number of neighbors whose session is up.
func (b *netBGP) Up() int {
	n := 0
	for _, nb := range b.Neighbors {
		if nb.State == "up" {
			n++
		}
	}
	return n
}

type netOSPF struct {
	Enabled      bool              `json:"enabled"`
	Options      bgpopt.Set        `json:"options"`
	RouterID     string            `json:"router_id"`
	Redistribute []string          `json:"redistribute"`
	RedMaps      map[string]string `json:"redistribute_route_maps"`
	Interfaces   []netOSPFIface    `json:"interfaces"`
	Areas        []netOSPFArea     `json:"areas"`
}

type netOSPFArea struct {
	Area      string     `json:"area"`
	Type      string     `json:"type"`
	NoSummary bool       `json:"no_summary"`
	Ranges    []string   `json:"ranges"`
	Options   bgpopt.Set `json:"options"`
}

// KindText is the type of the area in the words of the area's form (D390).
func (a netOSPFArea) KindText() string {
	switch {
	case a.Type == "stub" && a.NoSummary:
		return "Totally stubby"
	case a.Type == "stub":
		return "Stub"
	case a.Type == "nssa" && a.NoSummary:
		return "Totally NSSA"
	case a.Type == "nssa":
		return "NSSA"
	}
	return "Normal"
}

// AreaChoices are the areas the interfaces of the OSPF instance are in,
// each once, for the form.
func (o *netOSPF) AreaChoices() []string {
	var out []string
	for _, i := range o.Interfaces {
		if !has(out, i.Area) {
			out = append(out, i.Area)
		}
	}
	return out
}

type netOSPFIface struct {
	Interface string   `json:"interface"`
	Area      string   `json:"area"`
	Families  []string `json:"address_families"`
	Cost      int      `json:"cost"`
	// Passive is the interface's own setting (D389): true, false, or
	// nothing, which leaves it to the instance's Passive by Default.
	// IsPassive is what results; the API gives it and does not read it.
	Passive   *bool      `json:"passive"`
	IsPassive bool       `json:"is_passive,omitempty"`
	Network   string     `json:"network"`
	Hello     int        `json:"hello"`
	Dead      int        `json:"dead"`
	BFD       bool       `json:"bfd"`
	Key       string     `json:"key"`
	KeyID     int        `json:"key_id"`
	Algorithm string     `json:"algorithm"`
	Options   bgpopt.Set `json:"options"`

	// Live, for the page; never sent back.
	Live []ospfJSON `json:"-"`
}

// FamilyText says which OSPF the interface speaks, in words.
func (o netOSPFIface) FamilyText() string {
	v4, v6 := false, false
	for _, f := range o.Families {
		v4, v6 = v4 || f == "ipv4", v6 || f == "ipv6"
	}
	switch {
	case v4 && v6:
		return "IPv4 and IPv6"
	case v6:
		return "IPv6"
	}
	return "IPv4"
}

// Redistributes reports whether the OSPF instance announces routes of a kind.
func (o *netOSPF) Redistributes(what string) bool {
	for _, r := range o.Redistribute {
		if r == what {
			return true
		}
	}
	return false
}

type netNAT struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Interface string `json:"interface"`
	Side      string `json:"side"`
	Real      string `json:"real"`
	SeenAs    string `json:"seen_as"`
	Comment   string `json:"comment"`
	VPN       string `json:"vpn"`
}

// Kind is the rule's kind as the form's one choice has it.
func (n netNAT) Kind() string {
	switch {
	case n.Type == "port":
		return "port"
	case n.Side == "peer":
		return "static-peer"
	}
	return "static-local"
}

type netVR struct {
	Name         string     `json:"name"`
	Comment      string     `json:"comment"`
	Tags         []string   `json:"tags"`
	StaticRoutes []netRoute `json:"static_routes"`
	// Others is what the routing has different on each other member of
	// the cluster (D393); the API gives it and takes no notice of it.
	Others     []netOther `json:"other_members"`
	NAT        []netNAT   `json:"nat"`
	TunnelNAT  []netNAT   `json:"tunnel_nat"`
	BGP        *netBGP    `json:"bgp"`
	OSPF       *netOSPF   `json:"ospf"`
	Interfaces []string   `json:"interfaces"`
}

// BGPMap is the route map through which BGP announces routes of an origin.
func (v netVR) BGPMap(what string) string {
	if v.BGP == nil {
		return ""
	}
	return v.BGP.RedMaps[what]
}

// OSPFMap is the route map through which OSPF announces routes of an origin.
func (v netVR) OSPFMap(what string) string {
	if v.OSPF == nil {
		return ""
	}
	return v.OSPF.RedMaps[what]
}

// HasPortNAT reports whether a rule of the Virtual Router keeps connection
// state, which the page must warn about (D45).
func (v netVR) HasPortNAT() bool {
	for _, n := range append(append([]netNAT{}, v.NAT...), v.TunnelNAT...) {
		if n.Type == "port" {
			return true
		}
	}
	return false
}

type netLoop struct {
	Label         string   `json:"label"`
	ID            uint32   `json:"id"`
	VirtualRouter string   `json:"virtual_router"`
	Addresses     []string `json:"addresses"`
	Comment       string   `json:"comment"`
	Tags          []string `json:"tags"`
}

type netData struct {
	apiError
	// Tags are the tags there are; Only is the tag a list is narrowed to.
	Tags           []objTag `json:"tags"`
	Only           string
	Interfaces     []netIface       `json:"interfaces"`
	VRs            []netVR          `json:"virtual_routers"`
	Loops          []netLoop        `json:"loopbacks"`
	PrefixLists    []netPrefixList  `json:"prefix_lists"`
	RouteMaps      []netRouteMap    `json:"route_maps"`
	ASPathLists    []netBGPList     `json:"as_path_lists"`
	CommunityLists []netBGPList     `json:"community_lists"`
	PeerProfiles   []netPeerProfile `json:"bgp_peer_profiles"`
	BFDProfiles    []netBFD         `json:"bfd_profiles"`
	Assigned       []string         `json:"assigned_labels"`
	Pending        bool             `json:"pending"`

	// For the interface form.
	New                      bool
	Form                     netIface
	AddressText, GatewayText string
	IsOutside, LabelFixed    bool
	// Elsewhere are the configured interfaces whose label is on no
	// Ethernet interface shown: every one of the other member, and on this
	// gateway a label that is not assigned.
	Elsewhere []netIface
	// Port is the Ethernet interface the form is for (D184); the label is
	// then chosen on the form, from Choices. Tab is the open part.
	Port    string
	Choices []labelChoice
	Tab     string
	// A VLAN sub-interface (D189): the Ethernet interface it is on and its
	// number. Type, "out" or "in", narrows the labels offered; on the Add
	// VLAN form VLANText is the number as typed and Parents the choice of
	// Ethernet interfaces.
	PortParent string
	PortVLAN   int
	Type       string
	VLANText   string
	Parents    []port
}

func (s *Server) loadNet(tok string, p *page) *netData {
	d := &netData{}
	status, err := s.API.Do("GET", "/api/v1/network", tok, nil, d)
	switch {
	case err != nil:
		p.Error = "The configuration could not be read."
	case status != http.StatusOK:
		p.Error = d.Message
	}
	p.Pending = d.Pending
	return d
}

// result turns an API answer about a change to the candidate into what the
// page shows; it reports whether the change went through without problems.
func (p *page) result(status int, err error, ans configResult) bool {
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case len(ans.Problems) > 0:
		p.Problems = ans.Problems
	default:
		return true
	}
	return false
}

// portOf finds the Ethernet interface a form is for: by its device name,
// or by the label it carries. The ports are those of the gateway the admin
// is logged in to, so none is found while the other member's values are
// edited.
func (s *Server) portOf(tok string, p *page, device, label string) *port {
	if p.Over.Other() != nil || (device == "" && label == "") {
		return nil
	}
	s.fillPorts(tok, p)
	for i := range p.PortList {
		pt := &p.PortList[i]
		if (device != "" && pt.Device == device) || (device == "" && pt.Label == label) {
			return pt
		}
	}
	return nil
}

// ifaceType is the kind of interface a new VLAN was made for.
func ifaceType(t string) string {
	if t == "out" || t == "in" {
		return t
	}
	return ""
}

// labelChoice is one entry of the Label pull-down.
type labelChoice struct{ Value, Text string }

func labelText(label string) string {
	switch {
	case strings.HasPrefix(label, "OUT-"):
		return "Outside (" + label + ")"
	case strings.HasPrefix(label, "IN-"):
		return "Inside (" + label + ")"
	}
	return label
}

// labelsOf are the labels offered for an interface (D194): the next free
// Outside label and the next free Inside label, or the one of the type
// asked for, and before them the labels in keep: the one the interface
// carries and the one chosen on the form. A label is free when no
// interface of the gateway carries it.
//
// Also offered is every label the configuration has an interface for and
// no interface of the gateway carries: after hardware was replaced, each
// configured label is given to an interface of the new machine, whatever
// its number (D195).
func labelsOf(kind string, ports []port, configured []netIface, waiting map[string]string, keep ...string) []labelChoice {
	var out []labelChoice
	taken, have := map[string]bool{}, map[string]bool{}
	for _, pt := range ports {
		taken[pt.Label] = true
	}
	for _, l := range keep {
		if l != "" && !have[l] {
			out, have[l] = append(out, labelChoice{l, labelText(l)}), true
		}
	}
	// Labels that wait for an interface: those the other cluster member
	// gave and this gateway has no interface of the same name for (D198),
	// then those of the configuration.
	offer := func(l, why string) {
		isOut, isIn := strings.HasPrefix(l, "OUT-"), strings.HasPrefix(l, "IN-")
		if taken[l] || have[l] || !(isOut || isIn) || (kind == "out" && !isOut) || (kind == "in" && !isIn) {
			return
		}
		out, have[l] = append(out, labelChoice{l, labelText(l) + why}), true
		taken[l] = true // the next free label is one after these
	}
	var names []string
	for l := range waiting {
		names = append(names, l)
	}
	sort.Strings(names)
	for _, l := range names {
		offer(l, ", on "+waiting[l]+" of the other member")
	}
	for _, in := range configured {
		offer(in.Label, ", configured, not on an interface")
	}
	for _, t := range []struct {
		kind, prefix string
		max          int
	}{{"out", "OUT-", 998}, {"in", "IN-", 9999}} {
		if kind != "" && kind != t.kind {
			continue
		}
		for n := 1; n <= t.max; n++ {
			if l := fmt.Sprintf("%s%04d", t.prefix, n); !taken[l] {
				if !have[l] {
					out = append(out, labelChoice{l, labelText(l)})
				}
				break
			}
		}
	}
	return out
}

// vlanParents are the Ethernet interfaces a VLAN can be made on: every
// one that is not a VLAN itself and not a management interface.
func vlanParents(ports []port) []port {
	var out []port
	for _, pt := range ports {
		if pt.Parent == "" && !isMgmtLabel(pt.Label) {
			out = append(out, pt)
		}
	}
	return out
}

// ifaceVLANPage is the Add VLAN form (D189): the Ethernet interface, the
// VLAN number and the type of interface it is to be.
func (s *Server) ifaceVLANPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Add VLAN", "interfaces")
	if !ok {
		return
	}
	if p.Over.Other() != nil {
		http.Redirect(w, r, "/interfaces", http.StatusSeeOther)
		return
	}
	s.fillPorts(tok, &p)
	p.Net = &netData{Parents: vlanParents(p.PortList), Port: r.URL.Query().Get("on"), Type: "in"}
	s.render(w, http.StatusOK, "ifacevlan.html", p)
}

func (s *Server) ifaceVLANPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Add VLAN", "interfaces")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d := &netData{Port: f("port"), VLANText: f("vlan"), Type: ifaceType(f("type"))}
	id, err := strconv.Atoi(d.VLANText)
	var ans struct {
		apiError
		Device string `json:"device"`
	}
	switch {
	case d.Port == "":
		p.Error = "Select the Ethernet interface for the VLAN."
	case err != nil || id < 1 || id > 4094:
		p.Error = "The VLAN number must be a number from 1 to 4094."
	case d.Type == "":
		p.Error = "Select the type: Outside or Inside."
	default:
		status, err := s.API.Do("POST", "/api/v1/vlans", tok, map[string]any{"device": d.Port, "vlan": id}, &ans)
		switch {
		case err != nil:
			p.Error = "The gateway did not answer."
		case status != http.StatusOK:
			p.Error = ans.Message
		default:
			// On to the new interface's page, to give it its label.
			http.Redirect(w, r, "/interfaces/edit?port="+url.QueryEscape(ans.Device)+"&type="+d.Type, http.StatusSeeOther)
			return
		}
	}
	s.fillPorts(tok, &p)
	d.Parents = vlanParents(p.PortList)
	p.Net = d
	s.render(w, http.StatusOK, "ifacevlan.html", p)
}

func ifaceTab(tab string) string {
	if tab == "advanced" || tab == "gateway" || tab == "tags" {
		return tab
	}
	return "ip"
}

func (s *Server) ifaceEdit(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Interface", "interfaces")
	if !ok {
		return
	}
	d := s.loadNet(tok, &p)
	label := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("label")))
	device := strings.TrimSpace(r.URL.Query().Get("port"))
	pt := s.portOf(tok, &p, device, label)
	switch {
	case pt != nil && isMgmtLabel(pt.Label):
		// A management interface is set under System, Management.
		http.Redirect(w, r, "/management/address/edit?if="+url.QueryEscape(pt.Label), http.StatusSeeOther)
		return
	case pt != nil:
		d.Type = ifaceType(r.URL.Query().Get("type"))
		label, d.Port, d.Choices = pt.Label, pt.Device, labelsOf(d.Type, p.PortList, d.Interfaces, p.Waiting, pt.Label)
		d.PortParent, d.PortVLAN = pt.Parent, pt.VLAN
	case device != "":
		http.Redirect(w, r, "/interfaces", http.StatusSeeOther)
		return
	case label == "":
		// There is no interface without a port or a label to open: a VLAN
		// is made on its own page (D201).
		http.Redirect(w, r, "/interfaces/vlan", http.StatusSeeOther)
		return
	}
	d.New = true
	for _, in := range d.Interfaces {
		if in.Label == label && label != "" {
			d.Form, d.New = in, false
		}
	}
	// A label that is not configured yet opens the form for it; no label
	// at all is the form for a VLAN, where the label is typed.
	if d.New {
		d.Form.Label = label
		if label != "" && !strings.HasPrefix(label, "OUT-") && len(d.VRs) > 0 {
			d.Form.VirtualRouter = d.VRs[0].Name
		}
	}
	d.LabelFixed, d.IsOutside = label != "", strings.HasPrefix(label, "OUT-")
	d.AddressText, d.GatewayText = strings.Join(d.Form.Addresses, "\n"), strings.Join(d.Form.Gateways, "\n")
	d.Tab = ifaceTab(r.URL.Query().Get("tab"))
	p.Net = d
	s.render(w, http.StatusOK, "ifaceedit.html", p)
}

func (s *Server) ifaceSave(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Interface", "interfaces")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	mtu, _ := strconv.Atoi(f("mtu"))
	form := netIface{Label: strings.ToUpper(f("label")), VirtualRouter: f("virtual_router"), Addresses: listField(r, "addresses", true),
		Gateways: listField(r, "gateways", false), MTU: mtu, Comment: f("comment"), Tags: tagsOf(r.PostForm)}
	isNew := f("new") == "1"
	action, tab := r.PostFormValue("action"), ifaceTab(f("tab"))
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		action, tab = "refresh", ifaceTab(t)
	}
	// The form of an Ethernet interface: the label is one of its fields.
	pt := s.portOf(tok, &p, f("port"), "")
	if f("port") != "" && (pt == nil || isMgmtLabel(pt.Label)) {
		http.Redirect(w, r, "/interfaces", http.StatusSeeOther)
		return
	}
	path := "/api/v1/interfaces/" + url.PathEscape(form.Label)
	again := func() {
		d := s.loadNet(tok, &p)
		d.New, d.Form, d.Tab = isNew, form, tab
		d.LabelFixed, d.IsOutside = f("fixed") == "1" || !isNew, strings.HasPrefix(form.Label, "OUT-")
		if pt != nil {
			d.Type = ifaceType(f("type"))
			d.Port, d.Choices = pt.Device, labelsOf(d.Type, p.PortList, d.Interfaces, p.Waiting, pt.Label, form.Label)
			d.PortParent, d.PortVLAN = pt.Parent, pt.VLAN
			if d.Tab == "gateway" && !d.IsOutside {
				d.Tab = "ip" // only an Outside interface has that tab
			}
			d.New = true
			for _, in := range d.Interfaces {
				if in.Label == form.Label && form.Label != "" {
					d.New = false
				}
			}
			if form.Label != "" && !d.IsOutside && d.Form.VirtualRouter == "" && len(d.VRs) > 0 {
				d.Form.VirtualRouter = d.VRs[0].Name
			}
		}
		d.AddressText, d.GatewayText = strings.Join(form.Addresses, "\n"), strings.Join(form.Gateways, "\n")
		p.Net = d
		s.render(w, http.StatusOK, "ifaceedit.html", p)
	}
	var ans configResult
	switch action {
	case "refresh":
		// Another tab, or another label chosen: the form as it was typed.
		again()
	case "delete-vlan":
		if pt == nil || pt.Parent == "" {
			http.Redirect(w, r, "/interfaces", http.StatusSeeOther)
			return
		}
		var gone apiError
		status, err := s.API.Do("DELETE", "/api/v1/vlans/"+url.PathEscape(pt.Device), tok, nil, &gone)
		switch {
		case err != nil:
			p.Error = "The gateway did not answer."
			again()
		case status != http.StatusOK:
			p.Error = gone.Message
			again()
		default:
			http.Redirect(w, r, "/interfaces?done=vlan", http.StatusSeeOther)
		}
	case "delete":
		// The interface of an Ethernet interface or VLAN gives its label
		// up too: the commit frees it (D194).
		done := "deleted"
		if pt != nil {
			path, done = path+"?clear_label=1", "freed"
		}
		status, err := s.API.Do("DELETE", path, tok, nil, &ans)
		if !p.result(status, err, ans) && len(ans.Problems) == 0 {
			again()
			return
		}
		// Removed, even when something else still refers to it: the
		// Interfaces page then shows what does.
		http.Redirect(w, r, "/interfaces?done="+done, http.StatusSeeOther)
	case "save":
		done := "saved"
		if pt != nil {
			if form.Label == "" && len(form.Addresses)+len(form.Gateways) > 0 {
				p.Error = "Before you give the interface addresses, select a label for it."
				again()
				return
			}
			if form.Label != pt.Label {
				if msg := s.setPortLabel(tok, pt.Device, pt.Label, form.Label); msg != "" {
					p.Error = msg
					again()
					return
				}
				done = "labeled"
			}
			if form.Label == "" {
				http.Redirect(w, r, "/interfaces?done=unused", http.StatusSeeOther)
				return
			}
			configured := false
			for _, in := range s.loadNet(tok, &page{}).Interfaces {
				configured = configured || in.Label == form.Label
			}
			// A label alone is not yet an interface of the configuration.
			if !configured && len(form.Addresses)+len(form.Gateways)+len(form.Tags) == 0 && form.Comment == "" && form.MTU == 0 {
				http.Redirect(w, r, "/interfaces?done=label", http.StatusSeeOther)
				return
			}
			pt.Label = form.Label // the form shown again is that of the new label
		} else {
			if form.Label == "" {
				p.Error = "Give the interface its label."
				again()
				return
			}
			if isNew {
				for _, in := range s.loadNet(tok, &page{}).Interfaces {
					if in.Label == form.Label {
						p.Error = form.Label + " is configured already. Change that interface instead."
						again()
						return
					}
				}
			}
		}
		status, err := s.API.Do("PUT", path, tok, form, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, "/interfaces?done="+done, http.StatusSeeOther)
			return
		}
		isNew = isNew && len(ans.Problems) == 0
		again()
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
	}
}

func (s *Server) routing(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Virtual Routers", "routing")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	// Two tabs (D370): the Virtual Routers, and the routing tables of the
	// Outside interfaces, which belong to no Virtual Router.
	if r.URL.Query().Get("tab") == "outside" {
		p.Tab = "outside"
		s.loadRoutes(tok, &p, "", func(inst string) bool { return strings.HasPrefix(inst, "OUT-") })
		s.render(w, http.StatusOK, "routing.html", p)
		return
	}
	p.Tab = "vrs"
	s.neighborStates(tok, p.Net)
	// Narrowed to a tag (D203).
	if only := r.URL.Query().Get("tag"); only != "" {
		p.Net.Only = only
		kept := p.Net.VRs[:0:0]
		for _, v := range p.Net.VRs {
			if has(v.Tags, only) {
				kept = append(kept, v)
			}
		}
		p.Net.VRs = kept
	}
	p.FilterPath = "/routing"
	if p.Query = strings.TrimSpace(r.URL.Query().Get("q")); p.Query != "" {
		kept := p.Net.VRs[:0:0]
		for _, v := range p.Net.VRs {
			if len(found([]string{findText(v.Name, v.Comment, v.Tags, v.Interfaces)}, p.Query)) == 1 {
				kept = append(kept, v)
			}
		}
		p.Net.VRs = kept
	}
	s.render(w, http.StatusOK, "routing.html", p)
}

// vrTabs are the parts of a Virtual Router's page.
var vrTabs = map[string]bool{"general": true, "static": true, "bgp": true, "ospf": true, "nat": true, "routes": true, "tags": true}

// ifaceKind says in words what an interface of a Virtual Router is.
func ifaceKind(label string) string {
	switch {
	case strings.HasPrefix(label, "TUN-"):
		return "Tunnel Interface"
	case strings.HasPrefix(label, "LO-"):
		return "loopback"
	case strings.Contains(label, "."):
		return "Inside interface, VLAN"
	}
	return "Inside interface"
}

// vrPage is one Virtual Router: its parts as tabs.
func (s *Server) vrPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Virtual Routers", "routing")
	if !ok {
		return
	}
	p.Net = s.loadNet(tok, &p)
	s.neighborStates(tok, p.Net)
	name := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("name")))
	// OSPF has a page of its own too (D225).
	if r.URL.Query().Get("tab") == "ospf" {
		http.Redirect(w, r, "/routing/ospf?vr="+url.QueryEscape(name), http.StatusSeeOther)
		return
	}
	// BGP has a page of its own (D211); old links to the tab lead there.
	if r.URL.Query().Get("tab") == "bgp" {
		to := "/routing/bgp?vr=" + url.QueryEscape(name)
		if nb := strings.TrimSpace(r.URL.Query().Get("neighbor")); nb != "" {
			to += "&neighbor=" + url.QueryEscape(nb)
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	}
	// "Edit" of a static route opens the form with that route in it (D393).
	if vr := vrOf(p.Net, name); vr != nil && r.URL.Query().Get("tab") == "static" {
		if i, err := strconv.Atoi(r.URL.Query().Get("edit")); err == nil && i >= 0 && i < len(vr.StaticRoutes) {
			rt := vr.StaticRoutes[i]
			p.RouteForm, p.RouteIndex = &rt, i
		}
	}
	if !s.showVR(w, tok, &p, name, r.URL.Query().Get("tab"), r.URL.Query().Get("for")) {
		http.Redirect(w, r, "/routing", http.StatusSeeOther)
	}
}

// showVR renders the page of one Virtual Router with one tab open; it
// reports false, and writes nothing, when there is no such Virtual Router.
func (s *Server) showVR(w http.ResponseWriter, tok string, p *page, name, tab, lookup string) bool {
	for i := range p.Net.VRs {
		if p.Net.VRs[i].Name == name {
			p.VR = &p.Net.VRs[i]
		}
	}
	if p.VR == nil {
		return false
	}
	if !vrTabs[tab] {
		tab = "general"
	}
	p.Tab, p.Title = tab, name
	if tab == "routes" {
		s.loadRoutes(tok, p, lookup, func(inst string) bool { return inst == name })
	}
	s.render(w, http.StatusOK, "vr.html", *p)
	return true
}

// neighborStates puts the live state of each BGP neighbor beside its
// configuration. The state is that of the running configuration: a
// neighbor that is only in the candidate has none yet.
func (s *Server) neighborStates(tok string, d *netData) {
	var ans struct {
		BGP  []bgpJSON  `json:"bgp"`
		OSPF []ospfJSON `json:"ospf"`
	}
	if status, err := s.API.Do("GET", "/api/v1/status", tok, nil, &ans); err != nil || status != http.StatusOK {
		return
	}
	for i := range d.VRs {
		if d.VRs[i].OSPF != nil {
			for j := range d.VRs[i].OSPF.Interfaces {
				oi := &d.VRs[i].OSPF.Interfaces[j]
				for _, l := range ans.OSPF {
					if l.VirtualRouter == d.VRs[i].Name && l.Interface == oi.Interface {
						l.Class = stateClass(l.State)
						oi.Live = append(oi.Live, l)
					}
				}
			}
		}
		if d.VRs[i].BGP == nil {
			continue
		}
		for j := range d.VRs[i].BGP.Neighbors {
			n := &d.VRs[i].BGP.Neighbors[j]
			n.State, n.Class = "not committed yet", "connecting"
			for _, l := range ans.BGP {
				if l.VirtualRouter == d.VRs[i].Name && l.Address == n.ID() {
					n.State, n.Class, n.Since, n.Received, n.Sent = l.State, stateClass(l.State), l.Since, l.Received, l.Sent
					n.Detail = l.Detail
				}
			}
			if !n.Enabled {
				n.State, n.Class = "disabled", "disabled"
			}
		}
	}
}

func (s *Server) routingPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Virtual Routers", "routing")
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d := s.loadNet(tok, &p)
	var ans configResult
	var status int
	var err error
	vrPath := "/api/v1/virtual-routers/" + url.PathEscape(strings.ToUpper(f("vr")))
	find := func() *netVR {
		for i := range d.VRs {
			if d.VRs[i].Name == f("vr") {
				return &d.VRs[i]
			}
		}
		return nil
	}
	switch r.PostFormValue("action") {
	case "vr-add":
		status, err = s.API.Do("PUT", vrPath, tok, netVR{Name: strings.ToUpper(f("vr")), StaticRoutes: []netRoute{}, NAT: []netNAT{}}, &ans)
		if err == nil && status == http.StatusOK && len(ans.Problems) == 0 {
			http.Redirect(w, r, "/routing/vr?name="+url.QueryEscape(strings.ToUpper(f("vr"))), http.StatusSeeOther)
			return
		}
	case "vr-delete":
		status, err = s.API.Do("DELETE", vrPath, tok, nil, &ans)
	case "vr-tags":
		vr := find()
		if vr == nil {
			p.Error = "This Virtual Router does not exist."
			break
		}
		vr.Tags = tagsOf(r.PostForm)
		status, err = s.API.Do("PUT", vrPath, tok, vr, &ans)
	case "route-add":
		vr := find()
		if vr == nil {
			p.Error = "This Virtual Router does not exist."
			break
		}
		vr.StaticRoutes = append(vr.StaticRoutes, routeOf(f))
		status, err = s.API.Do("PUT", vrPath, tok, vr, &ans)
	case "route-save":
		// A route is changed in its place (D393): before, it could only
		// be deleted and added again.
		vr := find()
		i, cerr := strconv.Atoi(f("index"))
		if vr == nil || cerr != nil || i < 0 || i >= len(vr.StaticRoutes) {
			p.Error = "That route is not in the configuration now."
			break
		}
		vr.StaticRoutes[i] = routeOf(f)
		status, err = s.API.Do("PUT", vrPath, tok, vr, &ans)
	case "copy-routing":
		// The settings of BGP or OSPF as the other member has them (D393).
		what := f("what")
		if what != "bgp" && what != "ospf" {
			http.Error(w, "The action is not known.", http.StatusBadRequest)
			return
		}
		status, err = s.API.Do("POST", vrPath+"/copy-routing", tok, map[string]string{"what": what, "from": f("from")}, &ans)
		if p.result(status, err, ans) {
			back := bgpBack(strings.ToUpper(f("vr")), "neighbors")
			if what == "ospf" {
				back = ospfBack(strings.ToUpper(f("vr")), "interfaces")
			}
			http.Redirect(w, r, back+"&done=saved", http.StatusSeeOther)
			return
		}
	case "route-delete":
		vr := find()
		i, cerr := strconv.Atoi(f("index"))
		if vr == nil || cerr != nil || i < 0 || i >= len(vr.StaticRoutes) {
			p.Error = "That route is not in the configuration now."
			break
		}
		vr.StaticRoutes = append(vr.StaticRoutes[:i], vr.StaticRoutes[i+1:]...)
		status, err = s.API.Do("PUT", vrPath, tok, vr, &ans)
	case "nat-delete":
		vr := find()
		i, cerr := strconv.Atoi(f("index"))
		if vr == nil || cerr != nil || i < 0 || i >= len(vr.NAT) {
			p.Error = "That NAT rule is not in the configuration now."
			break
		}
		vr.NAT = append(vr.NAT[:i], vr.NAT[i+1:]...)
		status, err = s.API.Do("PUT", vrPath, tok, vr, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if p.Error == "" && p.result(status, err, ans) {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.Net = s.loadNet(tok, &p)
	s.neighborStates(tok, p.Net)
	// A change to one Virtual Router shows that Virtual Router again, on
	// the tab the change belongs to.
	action, tab := r.PostFormValue("action"), ""
	for prefix, t := range map[string]string{"route-": "static", "nat-": "nat"} {
		if strings.HasPrefix(action, prefix) {
			tab = t
		}
	}
	if tab != "" && s.showVR(w, tok, &p, strings.ToUpper(f("vr")), tab, "") {
		return
	}
	p.Tab, p.FilterPath = "vrs", "/routing"
	s.render(w, http.StatusOK, "routing.html", p)
}

// routeOf reads a static route from the form.
func routeOf(f func(string) string) netRoute {
	metric, _ := strconv.Atoi(f("metric"))
	rt := netRoute{Destination: f("destination"), NextHop: f("next_hop"), Gateway: f("gateway"), Interface: f("interface"), Metric: metric, Comment: f("comment")}
	if rt.NextHop == "discard" {
		rt.Gateway, rt.Interface = "", ""
	}
	return rt
}

// RouteBackup reports whether a static route is the backup of another
// (D393): one more route goes to the same destination with a lower
// administrative distance. A route with no distance set has 10.
func (v netVR) RouteBackup(i int) bool {
	distance := func(r netRoute) int {
		if r.Metric == 0 {
			return 10
		}
		return r.Metric
	}
	for j, r := range v.StaticRoutes {
		if j != i && r.Destination == v.StaticRoutes[i].Destination && distance(r) < distance(v.StaticRoutes[i]) {
			return true
		}
	}
	return false
}

// netOther is what the routing of a Virtual Router has different on
// another member of the cluster (D393): the routing is each member's own.
type netOther struct {
	UUID   string   `json:"uuid"`
	Name   string   `json:"name"`
	BGP    []string `json:"bgp"`
	OSPF   []string `json:"ospf"`
	Static []string `json:"static_routes"`
}

// otherLine is the line of one page about one other member.
type otherLine struct {
	UUID, Name string
	// Words is what is different, as one text.
	Words string
	// Copy: the other member has settings that this page can take.
	Copy bool
	// For the form of the copy.
	VR, What, CSRF string
	CanWrite       bool
}

// OtherMember returns, for the BGP ("bgp"), the OSPF ("ospf") or the
// Static Routes ("static") page of a Virtual Router, one line for each
// other member whose routing is different there.
func (p page) OtherMember(vr *netVR, what string) []otherLine {
	if vr == nil {
		return nil
	}
	var out []otherLine
	for _, o := range vr.Others {
		words := map[string][]string{"bgp": o.BGP, "ospf": o.OSPF, "static": o.Static}[what]
		if len(words) == 0 {
			continue
		}
		l := otherLine{UUID: o.UUID, Name: o.Name, Words: strings.Join(words, ", "), VR: vr.Name, What: what, CSRF: p.CSRF, CanWrite: p.CanWrite}
		if l.Name == "" {
			l.Name = o.UUID
		}
		// The copy takes the settings and the redistribution: not the
		// neighbors, and nothing when the other member has no BGP or OSPF.
		for _, w := range words {
			if what != "static" && !strings.HasPrefix(w, "the number of neighbors") && !strings.HasSuffix(w, "is set here and not there") {
				l.Copy = true
			}
		}
		out = append(out, l)
	}
	return out
}
