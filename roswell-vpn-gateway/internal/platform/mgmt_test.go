// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestTheManagementStanzaIsRewritten(t *testing.T) {
	const old = `# This file describes the network interfaces available on your system
source /etc/network/interfaces.d/*

# The loopback network interface
auto lo
iface lo inet loopback

# The primary network interface
allow-hotplug enX0
iface enX0 inet static
    address 172.30.103.11/24
    gateway 172.30.103.1
    # dns-* options are implemented by the resolvconf package, if installed
    dns-nameservers 172.31.10.31
iface enX0 inet6 auto

iface enX9 inet manual
`
	s := MgmtSettings{
		Addrs:    []netip.Prefix{netip.MustParsePrefix("172.30.10.111/24"), netip.MustParsePrefix("172.30.10.211/24")},
		Gateways: []netip.Addr{netip.MustParseAddr("172.30.10.1")},
		Routes:   []MgmtRoute{{Dst: netip.MustParsePrefix("10.99.0.0/16"), Via: netip.MustParseAddr("172.30.10.9")}},
	}
	got, ok := RewriteInterfaces(old, "enX0", s)
	if !ok {
		t.Fatal("a file that configures the port was not recognised")
	}
	for _, want := range []string{
		"auto lo\niface lo inet loopback", "allow-hotplug enX0", "iface enX0 inet6 auto", "iface enX9 inet manual", "source /etc/network/interfaces.d/*",
		"iface enX0 inet static\n    address 172.30.10.111/24\n    up ip addr add 172.30.10.211/24 dev enX0\n    gateway 172.30.10.1\n    up ip route replace 10.99.0.0/16 via 172.30.10.9 dev enX0\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the new file lacks %q:\n%s", want, got)
		}
	}
	for _, gone := range []string{"172.30.103.11", "172.30.103.1\n", "dns-nameservers"} {
		if strings.Contains(got, gone) {
			t.Errorf("the new file still holds %q:\n%s", gone, got)
		}
	}
	if strings.Count(got, "iface enX0 inet static") != 1 || strings.Count(got, "allow-hotplug enX0") != 1 {
		t.Errorf("stanzas doubled:\n%s", got)
	}
	// Writing it again changes nothing: it is its own input.
	if again, _ := RewriteInterfaces(got, "enX0", s); again != got {
		t.Errorf("a second rewrite differs:\n%s\n---\n%s", got, again)
	}
	// IPv6 addresses replace the IPv6 stanza too; a port with no line to
	// bring it up gets one.
	s6 := MgmtSettings{Addrs: []netip.Prefix{netip.MustParsePrefix("fd00::11/64")}, Gateways: []netip.Addr{netip.MustParseAddr("fd00::1")}}
	got6, _ := RewriteInterfaces("iface enX0 inet dhcp\niface enX0 inet6 auto\n", "enX0", s6)
	if !strings.Contains(got6, "iface enX0 inet dhcp") || strings.Contains(got6, "inet6 auto") || !strings.Contains(got6, "iface enX0 inet6 static\n    address fd00::11/64\n    gateway fd00::1\n") || !strings.Contains(got6, "allow-hotplug enX0") {
		t.Errorf("IPv6:\n%s", got6)
	}
	// A system where ifupdown does not configure the port is left alone.
	if same, ok := RewriteInterfaces("auto lo\niface lo inet loopback\n", "enX0", s); ok || same != "auto lo\niface lo inet loopback\n" {
		t.Errorf("a file without the port was rewritten:\n%s", same)
	}
}

func TestNameServersAreWritten(t *testing.T) {
	const old = "domain lab.example\nsearch lab.example\nnameserver 172.31.10.31\nnameserver 172.31.10.41\n"
	got := ResolvConf(old, MgmtSettings{DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}})
	if !strings.Contains(got, "nameserver 192.0.2.53\n") || strings.Contains(got, "172.31.10.31") || !strings.Contains(got, "search lab.example") {
		t.Errorf("servers replaced, search kept:\n%s", got)
	}
	got = ResolvConf(old, MgmtSettings{Search: []string{"a.example", "b.example"}})
	if !strings.Contains(got, "search a.example b.example\n") || !strings.Contains(got, "nameserver 172.31.10.31\nnameserver 172.31.10.41\n") {
		t.Errorf("search replaced, servers kept:\n%s", got)
	}
	if again := ResolvConf(got, MgmtSettings{Search: []string{"a.example", "b.example"}}); again != got {
		t.Errorf("a second write differs:\n%s", again)
	}
}

// The setup wizard's stanzas replace whatever the file had for the port,
// keep the rest, and are taken over by RewriteInterfaces afterwards (D305).
func TestSetupInterfaces(t *testing.T) {
	const old = `source /etc/network/interfaces.d/*

# The loopback network interface
auto lo
iface lo inet loopback

allow-hotplug enX0 enX3
iface enX0 inet dhcp
    # from the installer
iface enX3 inet manual
`
	m := MgmtSetup{Addr: netip.MustParsePrefix("10.206.0.40/24"), Gateway: netip.MustParseAddr("10.206.0.1"), V6: "off"}
	got := SetupInterfaces(old, "enX0", m)
	for _, want := range []string{
		"source /etc/network/interfaces.d/*", "auto lo\niface lo inet loopback", "allow-hotplug enX3\niface enX3 inet manual",
		"auto enX0\niface enX0 inet static\n    address 10.206.0.40/24\n    gateway 10.206.0.1\n    pre-up sysctl -q -w net.ipv6.conf.enX0.disable_ipv6=1\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	for _, gone := range []string{"inet dhcp", "from the installer", "allow-hotplug enX0"} {
		if strings.Contains(got, gone) {
			t.Errorf("still holds %q:\n%s", gone, got)
		}
	}
	if again := SetupInterfaces(got, "enX0", m); again != got {
		t.Errorf("a second run differs:\n%s\n---\n%s", got, again)
	}
	// DHCP and automatic IPv6; no gateway, no IPv6 line to switch it off.
	got = SetupInterfaces(old, "enX0", MgmtSetup{DHCP: true, V6: "auto"})
	if !strings.Contains(got, "iface enX0 inet dhcp\n") || !strings.Contains(got, "iface enX0 inet6 auto\n") || strings.Contains(got, "disable_ipv6") {
		t.Errorf("DHCP:\n%s", got)
	}
	// A fixed IPv6 address with its gateway, and no IPv4 gateway.
	got = SetupInterfaces("", "enX1", MgmtSetup{Addr: netip.MustParsePrefix("192.168.1.5/24"), V6: "static",
		Addr6: netip.MustParsePrefix("2001:db8::5/64"), Gateway6: netip.MustParseAddr("fe80::1")})
	if !strings.Contains(got, "iface enX1 inet6 static\n    address 2001:db8::5/64\n    gateway fe80::1\n") || strings.Contains(got, "    gateway 192") {
		t.Errorf("IPv6 fixed:\n%s", got)
	}
	// The web interface's rewrite recognises the port and replaces the
	// IPv4 stanza.
	s := MgmtSettings{Addrs: []netip.Prefix{netip.MustParsePrefix("10.206.0.41/24")}}
	if re, ok := RewriteInterfaces(SetupInterfaces(old, "enX0", m), "enX0", s); !ok || !strings.Contains(re, "address 10.206.0.41/24") || strings.Contains(re, "10.206.0.40") {
		t.Errorf("rewrite %v:\n%s", ok, re)
	}
}

func TestHostsFile(t *testing.T) {
	const old = "127.0.0.1\tlocalhost\n127.0.1.1\troswell-jump.lab.example.net\troswell-jump\n\n::1     localhost ip6-localhost ip6-loopback\n"
	got := HostsFile(old, "gw-setup", "lab.test")
	if !strings.Contains(got, "127.0.1.1\tgw-setup.lab.test\tgw-setup\n") || strings.Contains(got, "roswell-jump") || !strings.Contains(got, "::1     localhost") {
		t.Fatalf("%q", got)
	}
	if again := HostsFile(got, "gw-setup", "lab.test"); again != got {
		t.Fatalf("a second run differs: %q", again)
	}
	// No line for the machine: one is added after localhost.
	got = HostsFile("127.0.0.1\tlocalhost\n::1\tlocalhost\n", "vpn1", "")
	if got != "127.0.0.1\tlocalhost\n127.0.1.1\tvpn1\n::1\tlocalhost\n" {
		t.Fatalf("%q", got)
	}
}

// HostsFile changes only the names of the machine on the first line of
// 127.0.1.1 (D376): other names on that line (aliases) stay after them,
// and every other line stays as it is, also blank lines and another line
// of 127.0.1.1 (D386).
func TestHostsFileKeepsTheOtherLinesAndAliases(t *testing.T) {
	const old = "# The hosts of this machine.\n127.0.0.1\tlocalhost\n\n\n127.0.1.1\tgw1.lab.test\tgw1\tvpn.lab.test vpn # the VPN name\n127.0.1.1\tother-name\n\n::1\tlocalhost ip6-localhost\n"
	got := HostsFile(old, "gw1", "example.net")
	want := "# The hosts of this machine.\n127.0.0.1\tlocalhost\n\n\n127.0.1.1\tgw1.example.net\tgw1\tvpn.lab.test\tvpn # the VPN name\n127.0.1.1\tother-name\n\n::1\tlocalhost ip6-localhost\n"
	if got != want {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	if again := HostsFile(got, "gw1", "example.net"); again != got {
		t.Fatalf("a second run differs: %q", again)
	}
	// No domain now, and a new host name: the old names go, the aliases stay.
	if got := HostsFile(old, "gw9", ""); got != strings.Replace(old, "127.0.1.1\tgw1.lab.test\tgw1\tvpn.lab.test vpn", "127.0.1.1\tgw9\tvpn.lab.test\tvpn", 1) {
		t.Fatalf("%q", got)
	}
	// A file without a line break at its end gets the new line with one.
	if got := HostsFile("127.0.0.1\tlocalhost", "vpn1", ""); got != "127.0.0.1\tlocalhost\n127.0.1.1\tvpn1\n" {
		t.Fatalf("%q", got)
	}
	if got := HostsFile("", "vpn1", "lab.test"); got != "127.0.1.1\tvpn1.lab.test\tvpn1\n" {
		t.Fatalf("empty: %q", got)
	}
}

// One wizard runs setup at a time; another learns which console has it,
// and can take it once it is let go (D308).
func TestSetupLock(t *testing.T) {
	l := &Linux{SysRoot: t.TempDir()}
	if err := os.MkdirAll(filepath.Join(l.SysRoot, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	release, holder, err := l.SetupLock("tty1")
	if err != nil || release == nil || holder != "" {
		t.Fatalf("first: %v %q %v", release != nil, holder, err)
	}
	if r2, h2, err := l.SetupLock("ttyS0"); err != nil || r2 != nil || h2 != "tty1" {
		t.Fatalf("second: %v %q %v", r2 != nil, h2, err)
	}
	release()
	r3, _, err := l.SetupLock("ttyS0")
	if err != nil || r3 == nil {
		t.Fatalf("after release: %v", err)
	}
	r3()
}

// vtysh.conf gets the line that lets root in without PAM, once, and keeps
// Debian's own; a reload whose vtysh refused is told apart (D311).
func TestVtyshConf(t *testing.T) {
	got := VtyshConf("service integrated-vtysh-config\n")
	if !strings.HasPrefix(got, "service integrated-vtysh-config\n") || strings.Count(got, "username root nopassword\n") != 1 {
		t.Fatalf("%q", got)
	}
	if again := VtyshConf(got); again != got {
		t.Fatalf("a second run differs: %q", again)
	}
	if VtyshConf("") != "! The Roswell VPN Gateway runs vtysh as root without PAM (D311).\nusername root nopassword\n" {
		t.Fatalf("%q", VtyshConf(""))
	}
	if !refused("vtysh_pam: Failure to initialize pam: System error(4)") || refused("Lines To Add\n") {
		t.Fatal("refused")
	}
}

// vtysh, and frr-reload, which passes its environment on to the vtysh it
// runs, are run with an empty VTYSH_HISTFILE: vtysh keeps no history in
// /root (D334). Every other command keeps the environment it had.
func TestVtyshKeepsNoHistory(t *testing.T) {
	t.Setenv("VTYSH_HISTFILE", "/root/.history_frr")
	dir := t.TempDir()
	const script = "#!/bin/sh\nif [ \"${VTYSH_HISTFILE+set}\" = set ]; then printf 'set:%s' \"$VTYSH_HISTFILE\"; else printf unset; fi\n"
	for name, want := range map[string]string{
		"vtysh":          "set:",
		"frr-reload.py":  "set:",
		"systemctl":      "set:/root/.history_frr",
		"vtysh-for-test": "set:/root/.history_frr",
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		out, err := runCommand(t.Context(), path)
		if err != nil || string(out) != want {
			t.Errorf("%s: %q %v, want %q", name, out, err, want)
		}
	}
}

// The full name comes from the line for 127.0.1.1, as the setup wizard and
// Debian's installer write it (D355).
func TestFQDNFromHosts(t *testing.T) {
	for _, c := range []struct{ hosts, host, want string }{
		{"127.0.0.1\tlocalhost\n127.0.1.1\troswell-iso.lab.test\troswell-iso\n", "roswell-iso", "roswell-iso.lab.test"},
		{"127.0.1.1 vpn1\n", "vpn1", ""},
		{"127.0.1.1\tother.example.com other\n", "vpn1", ""},
		{"# 127.0.1.1 vpn1.old.test\n127.0.1.1 VPN1.Example.COM. vpn1 # note\n", "vpn1", "VPN1.Example.COM"},
		{"10.0.0.1 vpn1.example.com\n", "vpn1", ""},
		{HostsFile("127.0.0.1 localhost\n", "gw1", "lab.test"), "gw1", "gw1.lab.test"},
		{"127.0.1.1\tgw1.lab.test gw1\n", "gw1.lab.test", "gw1.lab.test"},
	} {
		if got := FQDNFromHosts(c.hosts, c.host); got != c.want {
			t.Errorf("FQDNFromHosts(%q, %q) = %q, want %q", c.hosts, c.host, got, c.want)
		}
	}
}

// install-test-1 (D356, D357): Debian's "iface enX0 inet6 auto" leaves the
// kernel taking the router's announcements, and dhcpcd takes them too, so
// the default route by the router is there twice, at metrics 1002 and
// 1024. The wizard listed its gateway twice.
func TestManagementNowTakesADoubledDefaultRouteOnce(t *testing.T) {
	const (
		routes4 = `[{"dst":"default","gateway":"172.30.10.1","protocol":"dhcp","prefsrc":"172.30.10.240","metric":1002,"flags":[]},{"dst":"172.30.10.0/24","protocol":"dhcp","scope":"link","prefsrc":"172.30.10.240","metric":1002,"flags":[]}]`
		routes6 = `[{"dst":"fd00:db8:cafe:300a::/64","protocol":"kernel","metric":256,"flags":[],"expires":2591936,"pref":"medium"},{"dst":"fd00:db8:cafe:300a::/64","protocol":"ra","metric":1002,"flags":[],"metrics":[{"mtu":1500}],"pref":"high"},{"dst":"fe80::/64","protocol":"kernel","metric":256,"flags":[],"pref":"medium"},{"dst":"default","gateway":"fe80::215:c6ff:fed7:9641","protocol":"ra","metric":1002,"flags":[],"metrics":[{"mtu":1500}],"pref":"high"},{"dst":"default","gateway":"fe80::215:c6ff:fed7:9641","protocol":"ra","metric":1024,"flags":[],"expires":1736,"metrics":[{"hoplimit":64}],"pref":"high"},{"dst":"fd00:99::/64","gateway":"fe80::215:c6ff:fed7:9641","protocol":"static","metric":1,"flags":[]},{"dst":"fd00:99::/64","gateway":"fe80::215:c6ff:fed7:9641","protocol":"static","metric":2,"flags":[]}]`
		addrs   = `[{"ifindex":2,"ifname":"enX0","addr_info":[{"family":"inet","local":"172.30.10.240","prefixlen":24,"scope":"global","dynamic":true},{"family":"inet6","local":"fd00:db8:cafe:300a:948a:65ff:feee:f1c5","prefixlen":64,"scope":"global","dynamic":true,"mngtmpaddr":true},{"family":"inet6","local":"fe80::7eb2:2116:484f:5dee","prefixlen":64,"scope":"link"}]}]`
	)
	l := &Linux{SysRoot: t.TempDir(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch strings.Join(append([]string{name}, args...), " ") {
		case "ip -j addr show dev enX0":
			return []byte(addrs), nil
		case "ip -j -4 route show dev enX0":
			return []byte(routes4), nil
		case "ip -j -6 route show dev enX0":
			return []byte(routes6), nil
		}
		return nil, fmt.Errorf("unexpected %s %v", name, args)
	}}
	s, err := l.ManagementNow(context.Background(), "enX0")
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.Addr{netip.MustParseAddr("172.30.10.1"), netip.MustParseAddr("fe80::215:c6ff:fed7:9641")}
	if !slices.Equal(s.Gateways, want) {
		t.Errorf("gateways %v, want %v", s.Gateways, want)
	}
	if len(s.Routes) != 1 {
		t.Errorf("routes %v, want the one static route once", s.Routes)
	}
}

func TestUniqueDefaultRoutes(t *testing.T) {
	gw4, gw6 := netip.MustParseAddr("172.30.10.1"), netip.MustParseAddr("fe80::215:c6ff:fed7:9641")
	in := []DefaultRoute{
		{Port: "enX0", Gateway: gw4},
		{Port: "enX0", Gateway: gw6, V6: true},
		{Port: "enX0", Gateway: gw6, V6: true}, // the same, at another metric
		{Port: "enX1", Gateway: gw6, V6: true}, // another port: another route
		{Port: "enX2", V6: true},               // no gateway
		{Port: "enX2", V6: true},
	}
	want := []DefaultRoute{in[0], in[1], in[3], in[4]}
	if got := uniqueDefaultRoutes(in); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
