// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"fmt"
	"net/http"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
)

// The gateway's own management settings (D174): host name, the addresses
// and routes of the management interface, name servers. They are part of
// the gateway's section of the configuration and are committed like the
// rest; in a cluster the session's Gateway choice says whose they are.

type systemRouteJSON struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway"`
	Comment     string `json:"comment"`
}

type systemPortJSON struct {
	Label     string   `json:"label"`
	Addresses []string `json:"addresses"`
}

type systemJSON struct {
	// Services: for a management interface that is named, the services
	// that answer on it.
	Services map[string][]string `json:"services"`
	Ports    []systemPortJSON    `json:"ports"`
	Hostname string              `json:"hostname"`
	// Domain and NoDomain (D376): none and false leave the domain as the
	// system has it.
	Domain       string            `json:"domain"`
	NoDomain     bool              `json:"no_domain"`
	Addresses    []string          `json:"addresses"`
	Gateways     []string          `json:"gateways"`
	StaticRoutes []systemRouteJSON `json:"static_routes"`
	DNSServers   []string          `json:"dns_servers"`
	DNSSearch    []string          `json:"dns_search"`
	// TimeServers and NoTimeServers (D372): none and false is the ntp.org
	// pool.
	TimeServers   []string `json:"time_servers"`
	NoTimeServers bool     `json:"no_time_servers"`
	// TimeZone (D389): none leaves the zone as the system has it.
	TimeZone string `json:"time_zone"`
}

func systemOut(s *config.System) systemJSON {
	out := systemJSON{Addresses: []string{}, Gateways: []string{}, StaticRoutes: []systemRouteJSON{}, DNSServers: []string{}, DNSSearch: []string{}, TimeServers: []string{}, Ports: []systemPortJSON{}}
	if s == nil {
		return out
	}
	out.Hostname, out.Addresses, out.Gateways = s.Hostname, list(s.Addresses), list(s.Gateways)
	out.Domain, out.NoDomain = s.Domain, s.NoDomain
	out.DNSServers, out.DNSSearch = list(s.DNSServers), list(s.DNSSearch)
	out.TimeServers, out.NoTimeServers = list(s.TimeServers), s.NoTimeServers
	out.TimeZone = s.TimeZone
	for _, r := range s.StaticRoutes {
		out.StaticRoutes = append(out.StaticRoutes, systemRouteJSON{Destination: r.Destination, Gateway: r.Gateway, Comment: r.Comment})
	}
	for _, p := range s.Ports {
		out.Ports = append(out.Ports, systemPortJSON{Label: p.Label, Addresses: list(p.Addresses)})
	}
	out.Services = s.Services
	return out
}

// systemGet returns what is configured (in the candidate) and, for the
// gateway the session is on, what its operating system has now.
func (s *Server) systemGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := map[string]any{"configured": systemOut(c.System), "set": !c.System.Empty(), "pending": pending, "gateway": c.GatewayName()}
	other := false
	clustered := false
	if ov, err := s.Backend(control.Request{Op: control.OpOverview}); err == nil && ov.Overview != nil {
		clustered = len(ov.Overview.Members) > 1
		other = s.editing(sess, ov.Overview.Members) != nil
	}
	out["other"], out["clustered"] = other, clustered
	// The time zones that this system knows (D389), for the list of the
	// Date and Time tab: the other member has the same ones.
	zones := []string{}
	now, err := s.Backend(control.Request{Op: control.OpSystem})
	if err == nil && now.System != nil {
		zones = list(now.System.TimeZones)
		now.System.TimeZones = nil
	}
	out["time_zones"] = zones
	if !other {
		// What the system has: shown beside the fields, and what the
		// fields start from before anything was set here.
		if err == nil && now.System != nil {
			out["now"] = now.System
		}
		// Every Ethernet interface of this gateway, for the Interfaces
		// tab: which are management interfaces, which are in use for
		// something else and where, and which are free (D177).
		if ports, err := s.Backend(control.Request{Op: control.OpPorts}); err == nil {
			list := []map[string]any{}
			for _, p := range ports.Ports {
				if p.Parent != "" {
					continue // a VLAN is no management interface (D189)
				}
				list = append(list, map[string]any{"device": p.Device, "mac": p.MAC, "link": p.Link, "label": p.Label, "instance": p.Instance,
					"addresses": p.Addresses, "primary": p.Label == localstate.MgmtLabel, "management": p.Label == localstate.MgmtLabel || localstate.IsMgmtMore(p.Label),
					"free": p.Label == ""})
			}
			out["interfaces"] = list
		}
	}
	reply(w, http.StatusOK, out)
}

func trimAll(in []string) []string {
	var out []string
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// systemPorts sets which of this gateway's unused interfaces are further
// management interfaces (D177). It is about this gateway's hardware, so
// it is done on the gateway the session is on, and takes effect at once.
func (s *Server) systemPorts(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in struct {
		Devices []string `json:"devices"`
	}
	if !read(w, r, &in) {
		return
	}
	if ov, err := s.Backend(control.Request{Op: control.OpOverview}); err == nil && ov.Overview != nil && s.editing(sess, ov.Overview.Members) != nil {
		fail(w, http.StatusConflict, "refused", "select the interfaces of the other member on that member")
		return
	}
	ports := s.ask(w, control.Request{Op: control.OpPorts})
	if ports == nil {
		return
	}
	want, used := map[string]bool{}, map[string]bool{}
	for _, d := range in.Devices {
		want[strings.TrimSpace(d)] = true
	}
	for _, p := range ports.Ports {
		used[p.Label] = true
	}
	changed := 0
	for _, p := range ports.Ports {
		switch {
		case localstate.IsMgmtMore(p.Label) && !want[p.Device]:
			if s.ask(w, control.Request{By: sess.name, Role: sess.role, Op: control.OpLabel, Label: p.Label}) == nil {
				return
			}
			changed++
		case p.Label == "" && want[p.Device] && p.Parent == "":
			label := ""
			for n := 2; n < 100 && label == ""; n++ {
				if l := fmt.Sprintf("Mgmt-%02d", n); !used[l] {
					label = l
				}
			}
			used[label] = true
			if s.ask(w, control.Request{By: sess.name, Role: sess.role, Op: control.OpLabel, Label: label, Device: p.Device}) == nil {
				return
			}
			changed++
		}
	}
	reply(w, http.StatusOK, map[string]any{"ok": true, "changed": changed})
}

// systemPut replaces the settings in the candidate. Part says which part
// of them the request carries, so that each page saves only its own:
// "address" (addresses and default gateways, also of further management
// interfaces), "routes" (static routes), "names" (host name, domain name,
// name servers, search domains) or "time" (time servers, D372).
func (s *Server) systemPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in struct {
		Part string `json:"part"`
		// For the part "interface": which management interface, by its label.
		Label string `json:"label"`
		// And which services answer on it.
		Allow []string `json:"allow"`
		// For the part "names" (D376): a request without these keys keeps
		// the domain as it is set, as a client of an earlier release
		// sends none.
		Domain   *string `json:"domain"`
		NoDomain *bool   `json:"no_domain"`
		// For the part "time" (D389): a request without this key keeps the
		// time zone as it is set.
		TimeZone *string `json:"time_zone"`
		systemJSON
	}
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	sys := config.System{}
	if c.System != nil {
		sys = *c.System
	}
	switch in.Part {
	case "interface":
		// One management interface: its addresses and the services that
		// answer on it (D178).
		label := strings.TrimSpace(in.Label)
		if label != localstate.MgmtLabel && !localstate.IsMgmtMore(label) {
			fail(w, http.StatusBadRequest, "bad_request", "give the management interface: Mgmt, Mgmt-02, ...")
			return
		}
		addrs := trimAll(in.Addresses)
		if label == localstate.MgmtLabel {
			sys.Addresses = addrs
		} else {
			var kept []config.SystemPort
			for _, p := range sys.Ports {
				if p.Label != label {
					kept = append(kept, p)
				}
			}
			if len(addrs) > 0 {
				kept = append(kept, config.SystemPort{Label: label, Addresses: addrs})
			}
			sort.Slice(kept, func(i, j int) bool { return kept[i].Label < kept[j].Label })
			sys.Ports = kept
		}
		// Every service ticked is the same as nothing said: the entry is
		// only kept when the interface is closed to something.
		allow := map[string]bool{}
		for _, v := range in.Allow {
			allow[strings.TrimSpace(v)] = true
		}
		var list []string
		for _, v := range config.ManagementServices {
			if allow[v] {
				list = append(list, v)
			}
		}
		services := map[string][]string{}
		for l, v := range sys.Services {
			if l != label {
				services[l] = v
			}
		}
		if len(list) < len(config.ManagementServices) {
			if list == nil {
				list = []string{}
			}
			services[label] = list
		}
		if len(services) == 0 {
			services = nil
		}
		sys.Services = services
	case "routes":
		// The default gateways and the routes to other networks.
		sys.Gateways = trimAll(in.Gateways)
		sys.StaticRoutes = nil
		for _, rt := range in.StaticRoutes {
			if d, g := strings.TrimSpace(rt.Destination), strings.TrimSpace(rt.Gateway); d != "" || g != "" {
				sys.StaticRoutes = append(sys.StaticRoutes, config.SystemRoute{Destination: d, Gateway: g, Comment: strings.TrimSpace(rt.Comment)})
			}
		}
	case "names":
		sys.Hostname = strings.ToLower(strings.TrimSpace(in.Hostname))
		sys.DNSServers, sys.DNSSearch = trimAll(in.DNSServers), trimAll(in.DNSSearch)
		for i := range sys.DNSSearch {
			sys.DNSSearch[i] = strings.ToLower(sys.DNSSearch[i])
		}
		if in.Domain != nil {
			sys.Domain = strings.ToLower(strings.TrimSpace(*in.Domain))
			if in.NoDomain == nil {
				sys.NoDomain = false
			}
		}
		if in.NoDomain != nil {
			sys.NoDomain = *in.NoDomain
			if sys.NoDomain && in.Domain == nil {
				sys.Domain = ""
			}
		}
	case "time":
		// None and not off is the default, the ntp.org pool. Off keeps no
		// server.
		sys.NoTimeServers, sys.TimeServers = in.NoTimeServers, nil
		if !in.NoTimeServers {
			for _, v := range trimAll(in.TimeServers) {
				sys.TimeServers = append(sys.TimeServers, strings.ToLower(v))
			}
		}
		if in.TimeZone != nil {
			sys.TimeZone = strings.TrimSpace(*in.TimeZone)
		}
	default:
		fail(w, http.StatusBadRequest, "bad_request", "give the part to set: interface, routes, names or time")
		return
	}
	// Where the gateway's requests go is a superuser's to change while
	// logins are asked of RADIUS or TACACS+ (D361).
	if c.AsksByMD5() && !isSuper(sess.role) && sys.Steering() != c.System.Steering() {
		fail(w, http.StatusForbidden, "forbidden", "only a superuser can change "+config.SteeringPart+", because these settings decide to which host the gateway sends the logins")
		return
	}
	if sys.Empty() {
		c.System = nil
	} else {
		c.System = &sys
	}
	s.store(w, r, sess, c)
}
