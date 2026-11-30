// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"net/netip"
	"os"
	"path/filepath"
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
    address 10.30.103.11/24
    gateway 10.30.103.1
    # dns-* options are implemented by the resolvconf package, if installed
    dns-nameservers 10.20.10.31
iface enX0 inet6 auto

iface enX9 inet manual
`
	s := MgmtSettings{
		Addrs:    []netip.Prefix{netip.MustParsePrefix("10.30.10.111/24"), netip.MustParsePrefix("10.30.10.211/24")},
		Gateways: []netip.Addr{netip.MustParseAddr("10.30.10.1")},
		Routes:   []MgmtRoute{{Dst: netip.MustParsePrefix("10.99.0.0/16"), Via: netip.MustParseAddr("10.30.10.9")}},
	}
	got, ok := RewriteInterfaces(old, "enX0", s)
	if !ok {
		t.Fatal("a file that configures the port was not recognised")
	}
	for _, want := range []string{
		"auto lo\niface lo inet loopback", "allow-hotplug enX0", "iface enX0 inet6 auto", "iface enX9 inet manual", "source /etc/network/interfaces.d/*",
		"iface enX0 inet static\n    address 10.30.10.111/24\n    up ip addr add 10.30.10.211/24 dev enX0\n    gateway 10.30.10.1\n    up ip route replace 10.99.0.0/16 via 10.30.10.9 dev enX0\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the new file lacks %q:\n%s", want, got)
		}
	}
	for _, gone := range []string{"10.30.103.11", "10.30.103.1\n", "dns-nameservers"} {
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
	const old = "domain lab.example\nsearch lab.example\nnameserver 10.20.10.31\nnameserver 10.20.10.41\n"
	got := ResolvConf(old, MgmtSettings{DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}})
	if !strings.Contains(got, "nameserver 192.0.2.53\n") || strings.Contains(got, "10.20.10.31") || !strings.Contains(got, "search lab.example") {
		t.Errorf("servers replaced, search kept:\n%s", got)
	}
	got = ResolvConf(old, MgmtSettings{Search: []string{"a.example", "b.example"}})
	if !strings.Contains(got, "search a.example b.example\n") || !strings.Contains(got, "nameserver 10.20.10.31\nnameserver 10.20.10.41\n") {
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
