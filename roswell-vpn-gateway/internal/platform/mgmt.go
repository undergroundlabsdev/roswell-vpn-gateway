// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// MgmtSettings is what the product sets on the management side of the
// gateway (D174). A list that is empty is left as the system has it.
type MgmtSettings struct {
	Hostname string
	// Domain is the gateway's domain (D376); NoDomain says that it has
	// none. Neither: the domain stays as the system has it. ManagementNow
	// gives the domain of /etc/hosts.
	Domain   string
	NoDomain bool
	Addrs    []netip.Prefix
	Gateways []netip.Addr
	Routes   []MgmtRoute
	DNS      []netip.Addr
	Search   []string
	// More are the further management interfaces (D177): each is put into
	// the management routing instance and given its addresses.
	More []MgmtPort
}

// MgmtPort is a further management interface.
type MgmtPort struct {
	Port  string
	Addrs []netip.Prefix
}

// MgmtRoute is a static route in the default routing instance.
type MgmtRoute struct {
	Dst netip.Prefix
	Via netip.Addr
}

// Management sets and reads the gateway's own management settings.
type Management interface {
	// ApplyManagement puts the settings in force on the management port
	// and in the operating system's own configuration, so that they are
	// there after a restart as well. It returns what it did, in words.
	ApplyManagement(ctx context.Context, port string, s MgmtSettings) ([]string, error)
	// ManagementNow reads what the system has now.
	ManagementNow(ctx context.Context, port string) (MgmtSettings, error)
}

// has reports whether the settings carry an address of the family.
func (s MgmtSettings) has(v4 bool) bool {
	for _, a := range s.Addrs {
		if a.Addr().Is4() == v4 {
			return true
		}
	}
	return false
}

const ifupdownMarker = "# Written by the Roswell VPN Gateway (System, Management). Change it there, not here."

// RewriteInterfaces returns an ifupdown "interfaces" file with the
// management port's stanzas replaced by ones made from the settings. A
// family with no address in the settings keeps the stanza it has. ok is
// false when the file does not configure the port at all, which means
// something other than ifupdown does.
func RewriteInterfaces(text, port string, s MgmtSettings) (out string, ok bool) {
	type block struct{ lines []string }
	var blocks []*block
	cur := &block{}
	blocks = append(blocks, cur)
	starts := func(l string) bool {
		f := strings.Fields(l)
		if len(f) == 0 || l[0] == ' ' || l[0] == '\t' {
			return false
		}
		switch {
		case f[0] == "iface", f[0] == "auto", f[0] == "source", f[0] == "source-directory", f[0] == "mapping", strings.HasPrefix(f[0], "allow-"), f[0] == "no-auto-down", f[0] == "no-scripts":
			return true
		}
		return false
	}
	for _, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		if l == ifupdownMarker {
			continue
		}
		if starts(l) {
			cur = &block{}
			blocks = append(blocks, cur)
		}
		cur.lines = append(cur.lines, l)
	}
	var keep []string
	brought := false
	for _, b := range blocks {
		if len(b.lines) == 0 {
			continue
		}
		f := strings.Fields(b.lines[0])
		if len(f) >= 3 && f[0] == "iface" && f[1] == port {
			ok = true
			if (f[2] == "inet" && s.has(true)) || (f[2] == "inet6" && s.has(false)) {
				continue
			}
		}
		if len(f) >= 2 && (f[0] == "auto" || strings.HasPrefix(f[0], "allow-")) {
			for _, n := range f[1:] {
				brought = brought || n == port
			}
		}
		keep = append(keep, b.lines...)
	}
	if !ok {
		return text, false
	}
	for len(keep) > 0 && strings.TrimSpace(keep[len(keep)-1]) == "" {
		keep = keep[:len(keep)-1]
	}
	var b strings.Builder
	b.WriteString(strings.Join(keep, "\n") + "\n")
	if !brought {
		fmt.Fprintf(&b, "allow-hotplug %s\n", port)
	}
	for _, v4 := range []bool{true, false} {
		if !s.has(v4) {
			continue
		}
		fam, ip := "inet", "ip"
		if !v4 {
			fam, ip = "inet6", "ip -6"
		}
		fmt.Fprintf(&b, "\n%s\niface %s %s static\n", ifupdownMarker, port, fam)
		first := true
		for _, a := range s.Addrs {
			if a.Addr().Is4() != v4 {
				continue
			}
			if first {
				fmt.Fprintf(&b, "    address %s\n", a)
				first = false
			} else {
				fmt.Fprintf(&b, "    up %s addr add %s dev %s\n", ip, a, port)
			}
		}
		for _, g := range s.Gateways {
			if g.Is4() == v4 {
				fmt.Fprintf(&b, "    gateway %s\n", g)
			}
		}
		for _, r := range s.Routes {
			if r.Dst.Addr().Is4() == v4 {
				fmt.Fprintf(&b, "    up %s route replace %s via %s dev %s\n", ip, r.Dst, r.Via, port)
			}
		}
	}
	return b.String(), true
}

// ResolvConf returns a resolv.conf with the name servers and search
// domains of the settings; what the settings leave empty is kept from the
// text there was.
func ResolvConf(old string, s MgmtSettings) string {
	var servers, search []string
	for _, l := range strings.Split(old, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) >= 2 && f[0] == "nameserver":
			servers = append(servers, f[1])
		case len(f) >= 2 && (f[0] == "search" || f[0] == "domain"):
			search = append(search, f[1:]...)
		}
	}
	if len(s.DNS) > 0 {
		servers = nil
		for _, d := range s.DNS {
			servers = append(servers, d.String())
		}
	}
	if len(s.Search) > 0 {
		search = s.Search
	}
	var b strings.Builder
	b.WriteString("# Written by the Roswell VPN Gateway (System, Management).\n")
	if len(search) > 0 {
		b.WriteString("search " + strings.Join(search, " ") + "\n")
	}
	for _, n := range servers {
		b.WriteString("nameserver " + n + "\n")
	}
	return b.String()
}

// MgmtSetup is how the setup wizard configures the management port at
// first boot (D305): a fixed IPv4 address or DHCP, and IPv6 off,
// automatic or fixed. A gateway or a name server may be left out.
type MgmtSetup struct {
	DHCP    bool
	Addr    netip.Prefix // IPv4, when not DHCP
	Gateway netip.Addr   // IPv4; not valid for none
	// V6 is "off", "auto" or "static".
	V6       string
	Addr6    netip.Prefix
	Gateway6 netip.Addr
}

// SetupInterfaces returns an ifupdown "interfaces" file in which the
// management port has the stanzas of the setup and nothing else of its
// own; what the file says of other interfaces (the loopback, a source
// line) is kept. The stanzas carry the marker of RewriteInterfaces, which
// takes them over when the management settings change in the web
// interface.
func SetupInterfaces(text, port string, m MgmtSetup) string {
	var keep []string
	skipping := false
	for _, l := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		f := strings.Fields(l)
		indented := len(l) > 0 && (l[0] == ' ' || l[0] == '\t')
		if l == ifupdownMarker {
			continue
		}
		if !indented && len(f) > 0 {
			skipping = false
			switch {
			case f[0] == "iface" && len(f) >= 2 && f[1] == port:
				skipping = true
				continue
			case f[0] == "auto" || strings.HasPrefix(f[0], "allow-"):
				var rest []string
				for _, n := range f[1:] {
					if n != port {
						rest = append(rest, n)
					}
				}
				if len(rest) == 0 {
					continue
				}
				l = f[0] + " " + strings.Join(rest, " ")
			}
		}
		if skipping && (indented || len(f) == 0) {
			if len(f) == 0 {
				skipping = false
				keep = append(keep, l)
			}
			continue
		}
		keep = append(keep, l)
	}
	for len(keep) > 0 && strings.TrimSpace(keep[len(keep)-1]) == "" {
		keep = keep[:len(keep)-1]
	}
	var b strings.Builder
	if len(keep) > 0 {
		b.WriteString(strings.Join(keep, "\n") + "\n\n")
	}
	fmt.Fprintf(&b, "%s\nauto %s\n", ifupdownMarker, port)
	if m.DHCP {
		fmt.Fprintf(&b, "iface %s inet dhcp\n", port)
	} else {
		fmt.Fprintf(&b, "iface %s inet static\n    address %s\n", port, m.Addr)
		if m.Gateway.IsValid() {
			fmt.Fprintf(&b, "    gateway %s\n", m.Gateway)
		}
	}
	switch m.V6 {
	case "auto":
		fmt.Fprintf(&b, "\n%s\niface %s inet6 auto\n", ifupdownMarker, port)
	case "static":
		fmt.Fprintf(&b, "\n%s\niface %s inet6 static\n    address %s\n", ifupdownMarker, port, m.Addr6)
		if m.Gateway6.IsValid() {
			fmt.Fprintf(&b, "    gateway %s\n", m.Gateway6)
		}
	default:
		// IPv6 off: the port makes no address of its own either.
		fmt.Fprintf(&b, "    pre-up sysctl -q -w net.ipv6.conf.%s.disable_ipv6=1\n", port)
	}
	return b.String()
}

// FQDNFromHosts finds this machine's full name in a hosts file: on the
// line for 127.0.1.1, as Debian's installer and HostsFile write it, the
// first name with a dot whose first part is the host name (D355). Empty
// when the machine has no domain.
func FQDNFromHosts(hosts, host string) string {
	host, _, _ = strings.Cut(host, ".")
	for _, l := range strings.Split(hosts, "\n") {
		l, _, _ = strings.Cut(l, "#")
		f := strings.Fields(l)
		if len(f) < 2 || f[0] != "127.0.1.1" {
			continue
		}
		for _, n := range f[1:] {
			first, rest, dot := strings.Cut(n, ".")
			if dot && rest != "" && strings.EqualFold(first, host) {
				return strings.TrimSuffix(n, ".")
			}
		}
	}
	return ""
}

// HostsFile returns a hosts file whose line for 127.0.1.1 names this
// machine, as Debian's installer writes it: the full name first when there
// is a domain, then the host name. The line is added when there is none.
// Only the first line of 127.0.1.1 changes: its old names of the machine
// (the first name, and each name with the same first part) give way to
// the new ones, its other names (aliases) and its comment stay after them.
// Every other line stays as it is (D376, D386).
func HostsFile(old, host, domain string) string {
	names := []string{host}
	if domain != "" {
		names = []string{host + "." + domain, host}
	}
	lines := strings.Split(old, "\n")
	for i, l := range lines {
		text, comment, hasComment := strings.Cut(l, "#")
		f := strings.Fields(text)
		if len(f) == 0 || f[0] != "127.0.1.1" {
			continue
		}
		line := append([]string{"127.0.1.1"}, names...)
		if len(f) > 1 {
			was, _, _ := strings.Cut(f[1], ".")
			for _, n := range f[2:] {
				first, _, _ := strings.Cut(n, ".")
				if !strings.EqualFold(first, was) && !strings.EqualFold(first, host) {
					line = append(line, n)
				}
			}
		}
		lines[i] = strings.Join(line, "\t")
		if hasComment {
			lines[i] += " #" + comment
		}
		return strings.Join(lines, "\n")
	}
	at := 0
	for i, l := range lines {
		if f := strings.Fields(l); len(f) > 0 && f[0] == "127.0.0.1" {
			at = i + 1
		}
	}
	lines = append(lines[:at], append([]string{"127.0.1.1\t" + strings.Join(names, "\t")}, lines[at:]...)...)
	out := strings.Join(lines, "\n")
	if !strings.HasSuffix(out, "\n") {
		out += "\n"
	}
	return out
}
