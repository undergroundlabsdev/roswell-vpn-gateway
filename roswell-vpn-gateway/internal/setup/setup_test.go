// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package setup

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/accounts"
)

func TestAddressAndGateway(t *testing.T) {
	ok := []struct {
		addr string
		bits int
	}{{"192.168.1.10", 24}, {"10.0.0.1", 8}, {"10.1.2.2", 30}}
	for _, c := range ok {
		if _, err := Address(c.addr, c.bits); err != nil {
			t.Errorf("%s/%d refused: %v", c.addr, c.bits, err)
		}
	}
	bad := map[string]struct {
		addr string
		bits int
		want string
	}{
		"empty":     {"", 24, "type the address"},
		"v6":        {"2001:db8::1", 24, "not an IPv4"},
		"words":     {"gateway", 24, "not an IPv4"},
		"network":   {"192.168.1.0", 24, "this is the address of the subnet"},
		"broadcast": {"192.168.1.255", 24, "broadcast"},
		"loopback":  {"127.0.0.1", 8, "cannot give this address to a port"},
		"apipa":     {"169.254.3.4", 16, "169.254"},
	}
	for name, c := range bad {
		if _, err := Address(c.addr, c.bits); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	port, _ := Address("192.168.1.10", 24)
	if g, err := Gateway("", port); err != nil || g.IsValid() {
		t.Errorf("no gateway: %v %v", g, err)
	}
	if _, err := Gateway("192.168.1.1", port); err != nil {
		t.Error(err)
	}
	for in, want := range map[string]string{"192.168.2.1": "in the subnet of this port", "192.168.1.10": "the address of this gateway", "192.168.1.255": "broadcast", "x": "not an IPv4"} {
		if _, err := Gateway(in, port); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("gateway %s: %v, want %q", in, err, want)
		}
	}
}

func TestIPv6(t *testing.T) {
	p, err := Address6("2001:db8::5", 64)
	if err != nil {
		t.Fatal(err)
	}
	for in, ok := range map[string]bool{"": true, "fe80::1": true, "2001:db8::1": true, "2001:db9::1": false, "2001:db8::5": false, "10.0.0.1": false} {
		if _, err := Gateway6(in, p); (err == nil) != ok {
			t.Errorf("gateway6 %q: %v", in, err)
		}
	}
	if _, err := Address6("fe80::5", 64); err == nil {
		t.Error("a link-local address was taken")
	}
	if _, err := Address6("2001:db8::5", 129); err == nil {
		t.Error("prefix 129 was taken")
	}
}

func TestNames(t *testing.T) {
	if h, err := Host(" VPN-1 "); err != nil || h != "vpn-1" {
		t.Errorf("%q %v", h, err)
	}
	for _, bad := range []string{"", "vpn.example.com", "-vpn", "vpn_1", strings.Repeat("a", 64)} {
		if _, err := Host(bad); err == nil {
			t.Errorf("host %q taken", bad)
		}
	}
	if d, err := Domain("Example.COM."); err != nil || d != "example.com" {
		t.Errorf("%q %v", d, err)
	}
	if _, err := Domain("exa mple.com"); err == nil {
		t.Error("a space was taken")
	}
	for in, ok := range map[string]bool{"": true, "10.0.0.1": true, "ntp.example.com": true, "ntp": false, "a b": false} {
		if _, err := TimeServer(in); (err == nil) != ok {
			t.Errorf("time server %q: %v", in, err)
		}
	}
}

func TestWhenAndPassword(t *testing.T) {
	loc := time.FixedZone("X", 3600)
	w, err := When("2026-11-29", "14:05", loc)
	if err != nil || w.UTC().Hour() != 13 {
		t.Errorf("%v %v", w, err)
	}
	if _, err := When("29/11/2026", "14:05", loc); err == nil {
		t.Error("a day-month-year date was taken")
	}
	if _, err := When("2001-01-01", "00:00", loc); err == nil {
		t.Error("a date long gone was taken")
	}
	if err := Password("a-good-long-one", "a-good-long-one"); err != nil {
		t.Error(err)
	}
	for _, c := range [][2]string{{"short", "short"}, {"a-good-long-one", "another-long-one"}} {
		if err := Password(c[0], c[1]); err == nil {
			t.Errorf("%v taken", c)
		}
	}
}

func TestSaveLoadAndSetup(t *testing.T) {
	dir := t.TempDir()
	if a, err := Load(dir); err != nil || a.Port != "" {
		t.Fatalf("nothing saved: %+v %v", a, err)
	}
	a := Answers{Port: "enX0", Address: "10.206.0.40", Prefix: 24, Gateway: "10.206.0.1", DNS: []string{"10.206.0.53", ""},
		V6: V6Static, Address6: "2001:db8::40", Prefix6: 64, Gateway6: "fe80::1", Host: "gw-test", Domain: "lab.test"}
	if err := Save(dir, a); err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir)
	if err != nil || b.Address != a.Address || b.Gateway6 != a.Gateway6 {
		t.Fatalf("%+v %v", b, err)
	}
	m, err := b.Setup()
	if err != nil || m.Addr != netip.MustParsePrefix("10.206.0.40/24") || m.Gateway6 != netip.MustParseAddr("fe80::1") || m.V6 != V6Static {
		t.Fatalf("%+v %v", m, err)
	}
	s := b.Management()
	if s.Hostname != "gw-test" || len(s.DNS) != 1 || len(s.Search) != 1 {
		t.Fatalf("%+v", s)
	}
	if m, err := (Answers{DHCP: true}).Setup(); err != nil || !m.DHCP || m.V6 != V6Off {
		t.Fatalf("DHCP: %+v %v", m, err)
	}
	masks, prefixes := Masks()
	if masks[16] != "255.255.255.0 (/24)" || prefixes[16] != 24 || masks[0] != "255.0.0.0 (/8)" {
		t.Fatalf("%v", masks)
	}
}

// The administrator's SSH key goes into the store with the account; a setup
// that is run again has the key given then, and no other (D362).
func TestTheFirstAccountsKey(t *testing.T) {
	st, err := accounts.Open(filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.Iterations = 1000
	for _, c := range [][2]string{{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop", "alice@laptop"}, {"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJec= bob ecdsa", "bob ecdsa"}, {"", ""}} {
		keys, err := SSHKey(c[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := firstAccount(st, "a-good-long-one", keys); err != nil {
			t.Fatal(err)
		}
		have, err := st.Keys(accounts.InitialName)
		if err != nil || len(have) != len(keys) || (len(have) == 1 && have[0].Comment != c[1]) {
			t.Errorf("%q: %+v %v", c[1], have, err)
		}
	}
}
