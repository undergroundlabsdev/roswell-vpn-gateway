// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"reflect"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/localzone"
)

// System, Management (D174, D176): the gateway's own host name, management
// address and routes, and name servers. Two pages, each saving its half
// into the candidate. The forms have one plain field per value, in the
// words an admin who is no network specialist knows: IP address, subnet
// mask, default gateway, primary DNS server.

type systemRoute struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Comment     string `json:"comment"`
}

type systemPort struct {
	Label     string   `json:"label"`
	Addresses []string `json:"addresses"`
}

type systemSet struct {
	Services     map[string][]string `json:"services"`
	Ports        []systemPort        `json:"ports"`
	Hostname     string              `json:"hostname"`
	Domain       string              `json:"domain"`
	NoDomain     bool                `json:"no_domain"`
	Addresses    []string            `json:"addresses"`
	Gateways     []string            `json:"gateways"`
	StaticRoutes []systemRoute       `json:"static_routes"`
	DNSServers   []string            `json:"dns_servers"`
	DNSSearch    []string            `json:"dns_search"`
	// None and not off is the default: the ntp.org pool (D372).
	TimeServers   []string `json:"time_servers"`
	NoTimeServers bool     `json:"no_time_servers"`
	// None: the zone stays as the system has it (D389).
	TimeZone string `json:"time_zone"`
}

type systemData struct {
	apiError
	Configured systemSet `json:"configured"`
	Set        bool      `json:"set"`
	Gateway    string    `json:"gateway"`
	Other      bool      `json:"other"`
	Clustered  bool      `json:"clustered"`
	Now        *struct {
		Hostname  string        `json:"hostname"`
		Domain    string        `json:"domain"`
		Device    string        `json:"device"`
		Addresses []string      `json:"addresses"`
		Gateways  []string      `json:"gateways"`
		Routes    []systemRoute `json:"routes"`
		DNS       []string      `json:"dns"`
		Search    []string      `json:"search"`
		// What chrony does now (D372).
		TimeKnown     bool     `json:"time_known"`
		TimeFollows   string   `json:"time_follows"`
		TimeSources   int      `json:"time_sources"`
		TimeFromSetup []string `json:"time_from_setup"`
		// The time zone that the system has (D389).
		TimeZone string `json:"time_zone"`
	} `json:"now"`
	// TimeZones are the zones that the system knows (D389).
	TimeZones []string `json:"time_zones"`
	// Interfaces are the gateway's Ethernet interfaces (D177).
	Interfaces []struct {
		Device     string   `json:"device"`
		MAC        string   `json:"mac"`
		Link       bool     `json:"link"`
		Label      string   `json:"label"`
		Instance   string   `json:"instance"`
		Addresses  []string `json:"addresses"`
		Primary    bool     `json:"primary"`
		Management bool     `json:"management"`
		Free       bool     `json:"free"`
		Where      string   // the routing instance, in words
	} `json:"interfaces"`
	// Ifaces are the management interfaces, the first one first, for the
	// IP Address tab; Edit is the one whose page is open.
	Ifaces []mgmtIface
	Edit   *mgmtIface

	// For the forms: what is configured, or, where nothing is yet, what
	// the system has now, so that saving the page as it opens changes nothing.
	Hostname                       string
	GW4, GW6                       string
	Routes                         []routeRow
	HasRoutes                      bool
	RouteCount                     int
	DNSList, SearchList            []string
	Masks                          []maskOption
	NetFromSystem, NamesFromSystem bool
	Client                         string
	// The Time Servers tab (D372): the choice (default, servers or off),
	// the three fields, and the servers of the setup wizard of an earlier
	// release while they stay in use.
	TimeChoice    string
	TimeFields    []string
	TimeFromSetup []string
	// TimeZoneChoice is the zone that the list shows as selected (D389):
	// the one set, or without one the zone that the gateway has now.
	TimeZoneChoice string
	// The domain name field (D376): the domain set, or else the system's.
	// FullName is what it makes with the host name. CertNotes say which
	// web certificate of the PKI does not contain the full name.
	Domain, FullName string
	CertNotes        []string
}

// mgmtIface is a management interface as the IP Address tab lists it and
// as its own page sets it (D178): address and mask, and which management
// services answer on it.
type mgmtIface struct {
	Label, Device    string
	Primary, Link    bool
	Addresses        []string // IPv4 and IPv6 alike, each with its prefix length
	FromSystem       bool     // the address shown is the system's, not a setting yet
	HTTPS, SSH, Ping bool
	// SNMP: the interface is open to monitoring; it answers once SNMP is enabled (D244).
	SNMP bool
}

// fill sets the addresses of the interface, without those it gave itself.
func (m *mgmtIface) fill(addrs []string) {
	for _, a := range addrs {
		if pf, err := netip.ParsePrefix(a); err == nil && pf.Addr().IsLinkLocalUnicast() {
			continue
		}
		m.Addresses = append(m.Addresses, a)
	}
}

// routeRow is one line of the routes table: a network, its mask as a
// prefix length, the router that leads there, and a note.
type routeRow struct {
	N       int
	Network string
	Prefix  int
	Gateway string
	Note    string
}

// maskOption is a subnet mask as people know it, with its prefix length.
type maskOption struct {
	Bits  int
	Label string
}

func maskOptions() []maskOption {
	var out []maskOption
	for bits := 32; bits >= 8; bits-- {
		m := net.CIDRMask(bits, 32)
		out = append(out, maskOption{Bits: bits, Label: fmt.Sprintf("%d.%d.%d.%d  (/%d)", m[0], m[1], m[2], m[3], bits)})
	}
	return out
}

// emptyRoutes is how many blank lines the routes table offers.
const emptyRoutes = 3

func (s *Server) loadSystem(tok string, p *page, r *http.Request) {
	d := &systemData{Masks: maskOptions()}
	status, err := s.API.Do("GET", "/api/v1/system", tok, nil, d)
	switch {
	case err != nil:
		p.Error = "The management settings could not be read."
	case status != http.StatusOK:
		p.Error = d.Message
	}
	c := d.Configured
	addrs, gws, routes := c.Addresses, c.Gateways, c.StaticRoutes
	host, dns, search := c.Hostname, c.DNSServers, c.DNSSearch
	if n := d.Now; n != nil {
		if len(addrs)+len(gws)+len(routes) == 0 {
			addrs, gws, routes, d.NetFromSystem = n.Addresses, n.Gateways, n.Routes, true
		}
		if host == "" && c.Domain == "" && !c.NoDomain && len(dns)+len(search) == 0 {
			host, dns, search, d.NamesFromSystem = n.Hostname, n.DNS, n.Search, true
		}
	}
	d.Hostname = host
	d.Domain, d.FullName = fullName(c, d)
	_ = addrs
	for _, g := range gws {
		a, err := netip.ParseAddr(g)
		switch {
		case err == nil && a.IsLinkLocalUnicast():
			// A router the interface learned by itself; not a setting.
		case err == nil && a.Is4() && d.GW4 == "":
			d.GW4 = g
		case err == nil && !a.Is4() && d.GW6 == "":
			d.GW6 = g
		case err != nil && d.GW4 == "":
			d.GW4 = g // not valid yet: shown where it was most likely typed
		}
	}
	d.HasRoutes, d.RouteCount = len(routes) > 0, len(routes)
	for _, rt := range routes {
		row := routeRow{N: len(d.Routes), Network: rt.Destination, Prefix: 24, Gateway: rt.Gateway, Note: rt.Comment}
		// An IPv4 network is shown as address and mask; anything else
		// (IPv6, or something not yet valid) as it was written.
		if pf, err := netip.ParsePrefix(rt.Destination); err == nil && pf.Addr().Is4() && pf.Bits() >= 8 {
			row.Network, row.Prefix = pf.Addr().String(), pf.Bits()
		}
		d.Routes = append(d.Routes, row)
	}
	for i := 0; i < emptyRoutes; i++ {
		d.Routes = append(d.Routes, routeRow{N: len(d.Routes), Prefix: 24})
	}
	d.DNSList, d.SearchList = dns, search
	d.TimeChoice, d.TimeFields = timeDefault, c.TimeServers
	switch {
	case c.NoTimeServers:
		d.TimeChoice = timeOff
	case len(c.TimeServers) > 0:
		d.TimeChoice = timeServers
	case d.Now != nil && len(d.Now.TimeFromSetup) > 0:
		// Nothing set, and the earlier setup's servers are in use: shown
		// as they are, so that Save keeps them.
		d.TimeChoice, d.TimeFields, d.TimeFromSetup = timeServers, d.Now.TimeFromSetup, d.Now.TimeFromSetup
	}
	// The time zone (D389): the one set here; with none set, the zone
	// that the gateway has, so that a Save changes nothing by itself. A
	// zone that the list does not hold is added, so that it stays.
	d.TimeZoneChoice = c.TimeZone
	if d.TimeZoneChoice == "" && d.Now != nil {
		d.TimeZoneChoice = d.Now.TimeZone
	}
	if d.TimeZoneChoice != "" && !has(d.TimeZones, d.TimeZoneChoice) {
		d.TimeZones = append(d.TimeZones, d.TimeZoneChoice)
	}
	d.TimeFields = append([]string(nil), d.TimeFields...)
	for len(d.TimeFields) < maxTimeServers {
		d.TimeFields = append(d.TimeFields, "")
	}
	allows := func(label, svc string) bool {
		list, named := c.Services[label]
		if !named {
			return true
		}
		for _, v := range list {
			if v == svc {
				return true
			}
		}
		return false
	}
	for i := range d.Interfaces {
		in := &d.Interfaces[i]
		in.Where = where(in.Instance)
		if !in.Management {
			continue
		}
		m := mgmtIface{Label: in.Label, Device: in.Device, Primary: in.Primary, Link: in.Link,
			HTTPS: allows(in.Label, "https"), SSH: allows(in.Label, "ssh"), Ping: allows(in.Label, "ping"), SNMP: allows(in.Label, "snmp")}
		set := c.Addresses
		if !in.Primary {
			set = nil
			for _, sp := range c.Ports {
				if sp.Label == in.Label {
					set = sp.Addresses
				}
			}
		}
		switch {
		case len(set) > 0:
			m.fill(set)
		case in.Primary && d.Now != nil:
			// Nothing set yet: what the system has, without what the
			// interface got by itself.
			m.fill(d.Now.Addresses)
			m.FromSystem = len(m.Addresses) > 0
		}
		if m.Primary {
			d.Ifaces = append([]mgmtIface{m}, d.Ifaces...)
		} else {
			d.Ifaces = append(d.Ifaces, m)
		}
	}
	d.Client, _ = clientOutside(r, nil)
	p.System = d
}

// Management has four tabs (D177, D179): which interfaces are management
// interfaces, their addresses, the routes, and the host name and DNS.
func (s *Server) mgmtTab(w http.ResponseWriter, r *http.Request, tab string) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Tab = tab
	s.loadSystem(tok, &p, r)
	s.render(w, http.StatusOK, "mgmtnetwork.html", p)
}

func (s *Server) mgmtInterfacesPage(w http.ResponseWriter, r *http.Request) {
	s.mgmtTab(w, r, "interfaces")
}
func (s *Server) mgmtAddressPage(w http.ResponseWriter, r *http.Request) { s.mgmtTab(w, r, "address") }
func (s *Server) mgmtRoutesPage(w http.ResponseWriter, r *http.Request)  { s.mgmtTab(w, r, "routes") }

// mgmtInterfacesPost sets which unused interfaces are management interfaces.
func (s *Server) mgmtInterfacesPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Tab = "interfaces"
	devices := r.PostForm["device"]
	if devices == nil {
		devices = []string{}
	}
	var ans struct {
		apiError
		Changed int `json:"changed"`
	}
	status, err := s.API.Do("PUT", "/api/v1/system/interfaces", tok, map[string]any{"devices": devices}, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case ans.Changed == 0:
		p.Notice = "No change was made."
	default:
		p.Notice = "The change is complete. The interfaces that you selected are now in the management network. On the IP Address tab, give each interface an IP address."
	}
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	s.loadSystem(tok, &p, r)
	s.render(w, http.StatusOK, "mgmtnetwork.html", p)
}

func (s *Server) mgmtNamesPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Tab = "names"
	s.loadSystem(tok, &p, r)
	s.certNotes(tok, &p)
	s.render(w, http.StatusOK, "mgmtnames.html", p)
}

func (s *Server) mgmtSave(w http.ResponseWriter, r *http.Request, title, section, tab string, body map[string]any, saved string) {
	tok, p, ok := s.action(w, r, title, section)
	if !ok {
		return
	}
	tmpl := "mgmtnetwork.html"
	switch tab {
	case "names":
		tmpl = "mgmtnames.html"
	case "time":
		tmpl = "mgmttime.html"
	}
	p.Tab = tab
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/system", tok, body, &ans)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case len(ans.Problems) > 0:
		p.Problems = ans.Problems
	default:
		p.Notice = saved
	}
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	s.loadSystem(tok, &p, r)
	if tab == "names" {
		s.certNotes(tok, &p)
	}
	s.render(w, http.StatusOK, tmpl, p)
}

// withMask writes an address typed without a prefix length together with
// the mask chosen beside it. What the admin typed with a slash is kept.
func withMask(addr, bits string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" || strings.Contains(addr, "/") {
		return addr
	}
	return addr + "/" + strings.TrimSpace(bits)
}

// mgmtAddressEditPage is the page of one management interface: its
// address and mask, and the services that answer on it.
func (s *Server) mgmtAddressEditPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	// The part of the interface's page that is open (D381).
	p.Tab, p.Sub = "address", r.URL.Query().Get("sub")
	s.loadSystem(tok, &p, r)
	s.mgmtEdit(w, &p, r.URL.Query().Get("if"))
}

func (s *Server) mgmtEdit(w http.ResponseWriter, p *page, label string) {
	for i := range p.System.Ifaces {
		if p.System.Ifaces[i].Label == label {
			p.System.Edit = &p.System.Ifaces[i]
		}
	}
	if p.System.Edit == nil {
		p.Error = "That is not a management interface of this gateway. Select one from the list."
	}
	s.render(w, http.StatusOK, "mgmtnetwork.html", *p)
}

// mgmtAddressEditPost saves one management interface.
func (s *Server) mgmtAddressEditPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Tab, p.Sub = "address", r.URL.Query().Get("sub")
	f := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	label := f("if")
	addrs := listField(r, "addresses", true)
	allow := r.PostForm["service"]
	if allow == nil {
		allow = []string{}
	}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/system", tok, map[string]any{"part": "interface", "label": label, "addresses": addrs, "allow": allow}, &ans)
	p.Over = s.loadOverview(tok)
	p.Pending = p.Over.Pending
	s.loadSystem(tok, &p, r)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case len(ans.Problems) > 0:
		p.Problems = ans.Problems
	default:
		// Back to the list, with the notice.
		p.Notice = "The change is saved. It takes effect when you commit. After you commit, the gateway asks you to confirm that you can still reach it."
		s.render(w, http.StatusOK, "mgmtnetwork.html", p)
		return
	}
	s.mgmtEdit(w, &p, label)
}

// mgmtRoutesPost saves the default gateways and the routes to other networks.
func (s *Server) mgmtRoutesPost(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	gws := []string{}
	for _, g := range []string{f("gw4"), f("gw6")} {
		if g != "" {
			gws = append(gws, g)
		}
	}
	routes := []systemRoute{}
	for i := 0; i < 64; i++ {
		n := strconv.Itoa(i)
		if _, ok := r.PostForm["rt_net_"+n]; !ok {
			break
		}
		if network, gw := f("rt_net_"+n), f("rt_gw_"+n); network != "" || gw != "" {
			routes = append(routes, systemRoute{Destination: withMask(network, f("rt_mask_"+n)), Gateway: gw, Comment: f("rt_note_" + n)})
		}
	}
	s.mgmtSave(w, r, "Management", "mgmt-network", "routes",
		map[string]any{"part": "routes", "gateways": gws, "static_routes": routes},
		"The change is saved. The default gateway and the routes change when you commit. After you commit, the gateway asks you to confirm that you can still reach it.")
}

// mgmtNamesPost saves the host name, name servers and search domains.
func (s *Server) mgmtNamesPost(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	f := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	dns, search := listField(r, "dns_servers", false), listField(r, "dns_search", false)
	body := map[string]any{"part": "names", "hostname": f("hostname"), "dns_servers": dns, "dns_search": search}
	domainField(body, f("domain"), f("domain_shown"))
	s.mgmtSave(w, r, "Management", "mgmt-network", "names", body,
		"The change is saved. It takes effect when you commit.")
}

// The choices of the Time Servers tab (D372).
const (
	timeDefault    = "default"
	timeServers    = "servers"
	timeOff        = "off"
	maxTimeServers = 3
)

func (s *Server) mgmtTimePage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	p.Tab = "time"
	s.loadSystem(tok, &p, r)
	s.render(w, http.StatusOK, "mgmttime.html", p)
}

// mgmtTimePost saves the time servers: ntp.org, the servers typed, or off.
func (s *Server) mgmtTimePost(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	servers := []string{}
	off := false
	switch r.PostFormValue("time") {
	case timeServers:
		servers = listField(r, "time_server", false)
		if len(servers) == 0 {
			tok, p, ok := s.action(w, r, "Management", "mgmt-network")
			if !ok {
				return
			}
			p.Tab = "time"
			p.Error = "Type at least one time server, or select ntp.org or Off."
			s.loadSystem(tok, &p, r)
			s.render(w, http.StatusOK, "mgmttime.html", p)
			return
		}
	case timeOff:
		off = true
	default:
		// ntp.org. Where the servers of an earlier setup are in use, the
		// pool is named: nothing set keeps those servers (D372).
		if r.PostFormValue("from_setup") == "1" {
			servers = []string{"pool.ntp.org"}
		}
	}
	body := map[string]any{"part": "time", "time_servers": servers, "no_time_servers": off}
	// The time zone (D389), when the form holds the field: a form of
	// before does not, and then the zone stays as it is set.
	if zone, sent := r.PostForm["time_zone"]; sent && len(zone) > 0 {
		body["time_zone"] = strings.TrimSpace(zone[0])
	}
	s.mgmtSave(w, r, "Management", "mgmt-network", "time", body,
		"The change is saved. It takes effect when you commit.")
}

// zoneNow names the time zone of this gateway for a hint beside a time of
// day (D389): ", America/New_York". It names none while the page shows the
// other member's settings, whose zone this gateway does not know.
func zoneNow(other any) string {
	if other != nil && !reflect.ValueOf(other).IsZero() {
		return ""
	}
	name := localzone.Get().String()
	if name == "" || name == "Local" {
		return ""
	}
	return ", " + name
}
