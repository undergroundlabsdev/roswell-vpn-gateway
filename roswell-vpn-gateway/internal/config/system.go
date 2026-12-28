// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// System is one gateway's own management settings (D174): its host name,
// the addresses and routes of its management interface, and its name
// servers. It is part of that gateway's section of the file. A gateway
// with none is left as its operating system has it; a list that is left
// empty is left as it is as well.
type System struct {
	Hostname string `yaml:"hostname,omitempty"`
	// Domain is the gateway's domain name (D376): with the host name, it
	// makes the full name. None and NoDomain false: the domain stays as the
	// system has it.
	Domain string `yaml:"domain,omitempty"`
	// NoDomain: the gateway has no domain name (D376).
	NoDomain bool `yaml:"no_domain,omitempty"`
	// Addresses of the management interface, each with its prefix length.
	Addresses []string `yaml:"addresses,omitempty"`
	// Gateways are the default routes, at most one for IPv4 and one for IPv6.
	Gateways []string `yaml:"gateways,omitempty"`
	// StaticRoutes are routes in the default routing instance, which only
	// management traffic uses.
	StaticRoutes []SystemRoute `yaml:"static_routes,omitempty"`
	DNSServers   []string      `yaml:"dns_servers,omitempty"`
	DNSSearch    []string      `yaml:"dns_search,omitempty"`
	// TimeServers are the gateway's time servers (D372): host names or
	// addresses, at most three, in place of the default. With none and
	// NoTimeServers false, the gateway uses the ntp.org pool
	// (DefaultTimePool).
	TimeServers []string `yaml:"time_servers,omitempty"`
	// NoTimeServers: the gateway uses no time server at all (D372).
	NoTimeServers bool `yaml:"no_time_servers,omitempty"`
	// TimeZone is the gateway's time zone (D389), a name of the time zone
	// database such as Europe/London or UTC. None: the zone stays as the
	// system has it, which is what the setup wizard set.
	TimeZone string `yaml:"time_zone,omitempty"`
	// Ports are the addresses of further management interfaces, by their
	// label (Mgmt-02, …; D177).
	Ports []SystemPort `yaml:"ports,omitempty"`
	// Services says, for a management interface (by its label, Mgmt or
	// Mgmt-02, …), which management services answer on it (D178): https
	// (the web interface), ssh, ping. An interface that is not named
	// answers all of them.
	Services map[string][]string `yaml:"services,omitempty"`
}

// The management services an interface can be closed to.
const (
	ServiceHTTPS = "https"
	ServiceSSH   = "ssh"
	ServicePing  = "ping"
	// ServiceSNMP: monitoring (D244). It also needs SNMP to be enabled.
	ServiceSNMP = "snmp"
)

// ManagementServices lists them, in the order they are shown.
var ManagementServices = []string{ServiceHTTPS, ServiceSSH, ServicePing, ServiceSNMP}

// ManagementLabel reports whether a label is a management interface's.
func ManagementLabel(label string) bool { return label == "Mgmt" || reMgmtPort.MatchString(label) }

// Allows reports whether the interface with the label answers the service.
func (s *System) Allows(label, service string) bool {
	if s == nil {
		return true
	}
	list, named := s.Services[label]
	if !named {
		return true
	}
	for _, v := range list {
		if v == service {
			return true
		}
	}
	return false
}

// SystemPort is a further management interface and its addresses.
type SystemPort struct {
	Label     string   `yaml:"label"`
	Addresses []string `yaml:"addresses,omitempty"`
}

// SystemRoute is a static route for management traffic.
type SystemRoute struct {
	Destination string `yaml:"destination"`
	Gateway     string `yaml:"gateway"`
	Comment     string `yaml:"comment,omitempty"`
}

// Empty reports whether nothing is set.
func (s *System) Empty() bool {
	return s == nil || s.Hostname == "" && s.Domain == "" && !s.NoDomain && !s.NoTimeServers && s.TimeZone == "" &&
		len(s.Addresses)+len(s.Gateways)+len(s.StaticRoutes)+len(s.DNSServers)+len(s.DNSSearch)+len(s.TimeServers)+len(s.Ports)+len(s.Services) == 0
}

// Steering is what of the settings decides which host an address or a name
// leads to from the management side (D361): the networks the gateway is
// in, its default gateways and routes, its name servers and search
// domains. Not its own address in a network, nor a comment.
func (s *System) Steering() string {
	if s == nil {
		return ""
	}
	var nets, routes []string
	add := func(addresses []string) {
		for _, a := range addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				a = p.Masked().String()
			}
			nets = append(nets, a)
		}
	}
	add(s.Addresses)
	for _, p := range s.Ports {
		add(p.Addresses)
	}
	for _, r := range s.StaticRoutes {
		routes = append(routes, r.Destination+">"+r.Gateway)
	}
	sort.Strings(nets)
	sort.Strings(routes)
	parts := [][]string{nets, s.Gateways, routes, s.DNSServers, s.DNSSearch}
	any := false
	var b strings.Builder
	for _, p := range parts {
		any = any || len(p) > 0
		b.WriteString(strings.Join(p, ",") + "|")
	}
	if !any {
		return ""
	}
	return b.String()
}

// NetworkKey is what of the settings can cut an admin off: a change of it
// is committed on trial.
func (s *System) NetworkKey() string {
	if s == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(strings.Join(s.Addresses, ",") + "|" + strings.Join(s.Gateways, ",") + "|")
	for _, r := range s.StaticRoutes {
		b.WriteString(r.Destination + ">" + r.Gateway + ",")
	}
	for _, p := range s.Ports {
		b.WriteString("|" + p.Label + "=" + strings.Join(p.Addresses, ","))
	}
	var named []string
	for l := range s.Services {
		named = append(named, l)
	}
	sort.Strings(named)
	for _, l := range named {
		b.WriteString("|" + l + ":" + strings.Join(s.Services[l], "+"))
	}
	return b.String()
}

var (
	reHostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	reMgmtPort  = regexp.MustCompile(`^Mgmt-(0[2-9]|[1-9][0-9])$`)
)

// validHostName accepts a host name or domain name in lower case.
func validHostName(n string, single bool) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	labels := strings.Split(n, ".")
	if single && len(labels) != 1 {
		return false
	}
	for _, l := range labels {
		if !reHostLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func (c *Config) validateSystem(ps *problems) {
	s := c.System
	if s.Empty() {
		return
	}
	const where = "Management"
	if s.Hostname != "" && !validHostName(s.Hostname, true) {
		ps.add(where, "host name %q: use up to 63 lower-case letters, digits and dashes, without a domain", s.Hostname)
	}
	s.validateDomain(ps, where)
	var nets []netip.Prefix
	seen := map[string]bool{}
	all := append([]string(nil), s.Addresses...)
	labels := map[string]bool{}
	for _, p := range s.Ports {
		if !reMgmtPort.MatchString(p.Label) {
			ps.add(where, "%q is not the label of a second or later management interface (Mgmt-02, Mgmt-03, ...)", p.Label)
		}
		if labels[p.Label] {
			ps.add(where, "interface %s is in the list two times", p.Label)
		}
		labels[p.Label] = true
		all = append(all, p.Addresses...)
	}
	for l, list := range s.Services {
		if !ManagementLabel(l) {
			ps.add(where, "%q is not a management interface", l)
		}
		for _, v := range list {
			if v != ServiceHTTPS && v != ServiceSSH && v != ServicePing && v != ServiceSNMP {
				ps.add(where, "interface %s: %q is not a management service (https, ssh, ping, snmp)", l, v)
			}
		}
	}
	// The first management interface is always there; it must not be the
	// only one and closed to both ways of administering the gateway
	// unless another interface is named that is open to one of them.
	open := s.Allows("Mgmt", ServiceHTTPS) || s.Allows("Mgmt", ServiceSSH)
	for l := range s.Services {
		open = open || s.Allows(l, ServiceHTTPS) || s.Allows(l, ServiceSSH)
	}
	for _, p := range s.Ports {
		open = open || s.Allows(p.Label, ServiceHTTPS) || s.Allows(p.Label, ServiceSSH)
	}
	if !open {
		ps.add(where, "no management interface answers HTTPS or SSH. With this configuration, no admin can manage the gateway")
	}
	for _, a := range all {
		p, err := netip.ParsePrefix(a)
		switch {
		case err != nil:
			ps.add(where, "address %q: write it with its prefix length, such as 192.0.2.10/24", a)
			continue
		case p.Addr().IsUnspecified() || p.Addr().IsLoopback() || p.Addr().IsMulticast() || p.Addr().IsLinkLocalUnicast():
			ps.add(where, "address %s cannot be a management address", a)
		case p.Addr().Is4() && p.Bits() < 31 && (p.Addr() == p.Masked().Addr() || isBroadcast(p)):
			ps.add(where, "address %s is the network or broadcast address of its subnet", a)
		case seen[p.String()]:
			ps.add(where, "address %s is in the list two times", a)
		}
		seen[p.String()] = true
		nets = append(nets, p.Masked())
	}
	inNets := func(a netip.Addr) bool {
		// Without addresses of that family here, the gateway's subnet is
		// whatever the operating system has; it is checked when applied.
		any := false
		for _, n := range nets {
			if n.Addr().Is4() == a.Is4() {
				any = true
				if n.Contains(a) {
					return true
				}
			}
		}
		return !any
	}
	fam := map[bool]int{}
	for _, g := range s.Gateways {
		a, err := ParseAddr(g)
		if err != nil {
			ps.add(where, "default route %q is not an IP address", g)
			continue
		}
		if fam[a.Is4()]++; fam[a.Is4()] > 1 {
			ps.add(where, "there is more than one default route for one address family")
		}
		if !a.IsLinkLocalUnicast() && !inNets(a) {
			ps.add(where, "default route %s is not in a subnet of the management interface", g)
		}
	}
	for _, r := range s.StaticRoutes {
		p, err := netip.ParsePrefix(r.Destination)
		if err != nil {
			ps.add(where, "static route %q: the destination must be a network with its prefix length, such as 10.20.0.0/16", r.Destination)
			continue
		}
		if p.Bits() == 0 {
			ps.add(where, "static route %s: set a default route as the default route, not here", r.Destination)
		}
		if p != p.Masked() {
			ps.add(where, "static route %s: the destination has host bits set. Did you mean %s?", r.Destination, p.Masked())
		}
		g, err := ParseAddr(r.Gateway)
		switch {
		case err != nil:
			ps.add(where, "static route %s: gateway %q is not an IP address", r.Destination, r.Gateway)
		case g.Is4() != p.Addr().Is4():
			ps.add(where, "static route %s: the gateway is of the other address family", r.Destination)
		case !g.IsLinkLocalUnicast() && !inNets(g):
			ps.add(where, "static route %s: gateway %s is not in a subnet of the management interface", r.Destination, r.Gateway)
		}
	}
	if len(s.DNSServers) > 3 {
		ps.add(where, "the gateway uses a maximum of three name servers")
	}
	for _, d := range s.DNSServers {
		if a, err := ParseNameServer(d); err != nil || a.IsUnspecified() {
			ps.add(where, "name server %q is not an IP address", d)
		}
	}
	if len(s.TimeServers) > 3 {
		ps.add(where, "the gateway uses a maximum of three time servers")
	}
	if len(s.TimeServers) > 0 && s.NoTimeServers {
		ps.add(where, "time_servers and no_time_servers cannot be set together. Remove one of them")
	}
	seenTime := map[string]bool{}
	for _, t := range s.TimeServers {
		if !ValidTimeServer(t) {
			ps.add(where, "time server %q is not an IP address or a full host name in lower case (for example, ntp.example.com)", t)
		}
		if seenTime[t] {
			ps.add(where, "time server %s is in the list two times", t)
		}
		seenTime[t] = true
	}
	if s.TimeZone != "" && !ValidTimeZone(s.TimeZone) {
		ps.add(where, "time zone %q is not a name of the time zone database. Use a name such as Europe/London, America/New_York or UTC", s.TimeZone)
	}
	if len(s.DNSSearch) > 6 {
		ps.add(where, "the gateway uses a maximum of six search domains")
	}
	for _, d := range s.DNSSearch {
		if !validHostName(d, false) {
			ps.add(where, "search domain %q is not a domain name", d)
		}
	}
}

// DefaultTimePool is the time servers of a gateway that has none set
// (D372): the pool of the NTP Pool Project.
const DefaultTimePool = "pool.ntp.org"

// ValidTimeServer reports whether a time server is an IP address that can
// be a server, or a full host name in lower case.
func ValidTimeServer(t string) bool {
	if a, err := netip.ParseAddr(t); err == nil {
		return a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast()
	}
	return strings.Contains(t, ".") && validHostName(t, false)
}

func isBroadcast(p netip.Prefix) bool {
	a := p.Addr().As4()
	host := 32 - p.Bits()
	for i := 0; i < host; i++ {
		if a[3-i/8]&(1<<(i%8)) == 0 {
			return false
		}
	}
	return true
}

// ValidTimeZone reports whether zone is a time zone that this system knows
// by that name (D389): a name of the time zone database, as the setup
// wizard lists them. "Local" is the system's own and names no zone.
func ValidTimeZone(zone string) bool {
	if zone == "" || zone == "Local" || len(zone) > 64 || strings.TrimSpace(zone) != zone {
		return false
	}
	for _, r := range zone {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '/' || r == '_' || r == '-' || r == '+') {
			return false
		}
	}
	_, err := time.LoadLocation(zone)
	return err == nil
}
