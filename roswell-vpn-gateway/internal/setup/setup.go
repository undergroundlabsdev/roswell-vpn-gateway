// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package setup holds what the setup wizard, vgw-setup, asks and checks
// (D305, SPEC §3.1): the answers, kept between runs so that a setup that
// was undone comes back with them filled in, the checks of each value in
// plain words, and the first account.
package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/sshkey"
)

// FileName is where the answers are kept, in the state directory. The
// password is never kept.
const FileName = "setup-answers.json"

// The choices of time servers (D372).
const (
	TimeDefault = "default" // ntp.org, pool.ntp.org
	TimeServers = "servers" // the servers typed, in place of ntp.org
	TimeOff     = "off"     // no time server
)

// Time is the choice of time servers, as the platform layer applies it.
// The answers of an earlier release have servers and no choice: those
// servers were the choice.
func (a Answers) Time() platform.TimeSync {
	switch {
	case a.TimeMode == TimeOff:
		return platform.TimeSync{Off: true}
	case a.TimeMode == TimeServers || (a.TimeMode == "" && len(a.Servers) > 0):
		return platform.TimeSync{Servers: append([]string(nil), a.Servers...)}
	}
	return platform.TimeSync{}
}

// IPv6 modes.
const (
	V6Off    = "off"
	V6Auto   = "auto"
	V6Static = "static"
)

// Answers are what the admin gave.
type Answers struct {
	Port     string   `json:"port"`
	DHCP     bool     `json:"dhcp,omitempty"`
	Address  string   `json:"address,omitempty"`
	Prefix   int      `json:"prefix,omitempty"`
	Gateway  string   `json:"gateway,omitempty"`
	DNS      []string `json:"dns,omitempty"`
	V6       string   `json:"ipv6,omitempty"`
	Address6 string   `json:"address6,omitempty"`
	Prefix6  int      `json:"prefix6,omitempty"`
	Gateway6 string   `json:"gateway6,omitempty"`
	Host     string   `json:"host,omitempty"`
	Domain   string   `json:"domain,omitempty"`
	TimeZone string   `json:"time_zone,omitempty"`
	// TimeMode is the choice of time servers (D372): TimeDefault (or
	// empty), TimeServers or TimeOff. Servers are those typed.
	TimeMode string   `json:"time_mode,omitempty"`
	Servers  []string `json:"time_servers,omitempty"`
	// SSHKey is the administrator's public key, or empty (D362).
	SSHKey string `json:"ssh_key,omitempty"`
}

// Load reads the answers of an earlier run; none is not an error.
func Load(dir string) (Answers, error) {
	var a Answers
	b, err := os.ReadFile(filepath.Join(dir, FileName))
	if errors.Is(err, os.ErrNotExist) {
		return a, nil
	}
	if err != nil {
		return a, err
	}
	return a, json.Unmarshal(b, &a)
}

// Save keeps the answers, readable by root alone.
func Save(dir string, a Answers) error {
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, FileName+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, FileName))
}

// Masks are the subnet masks offered, with their prefix lengths.
func Masks() (masks []string, prefixes []int) {
	for p := 8; p <= 30; p++ {
		v := ^uint32(0) << (32 - p)
		masks = append(masks, fmt.Sprintf("%d.%d.%d.%d (/%d)", v>>24, v>>16&0xff, v>>8&0xff, v&0xff, p))
		prefixes = append(prefixes, p)
	}
	return masks, prefixes
}

// Address checks an IPv4 address of the management port with its prefix
// length.
func Address(s string, prefix int) (netip.Prefix, error) {
	a, err := config.ParseAddr(strings.TrimSpace(s))
	switch {
	case s == "":
		return netip.Prefix{}, errors.New("type the address as four numbers with dots (for example, 192.168.1.10)")
	case err != nil || !a.Is4():
		return netip.Prefix{}, errors.New("this is not an IPv4 address. Type four numbers from 0 to 255 with dots (for example, 192.168.1.10)")
	case a.IsUnspecified(), a.IsLoopback(), a.IsMulticast(), a == netip.AddrFrom4([4]byte{255, 255, 255, 255}):
		return netip.Prefix{}, errors.New("you cannot give this address to a port")
	case a.IsLinkLocalUnicast():
		return netip.Prefix{}, errors.New("a machine gives a 169.254 address to itself. Type an address of your network")
	}
	p := netip.PrefixFrom(a, prefix)
	if prefix <= 30 {
		if a == p.Masked().Addr() {
			return p, errors.New("with this mask, this is the address of the subnet. Type the address of a machine")
		}
		if a == broadcast(p) {
			return p, errors.New("with this mask, this is the broadcast address of the subnet. Type the address of a machine")
		}
	}
	return p, nil
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Gateway checks the default gateway against the port's address: in its
// subnet and not the address itself. Empty is allowed.
func Gateway(s string, port netip.Prefix) (netip.Addr, error) {
	if strings.TrimSpace(s) == "" {
		return netip.Addr{}, nil
	}
	g, err := config.ParseAddr(strings.TrimSpace(s))
	switch {
	case err != nil || !g.Is4():
		return g, errors.New("this is not an IPv4 address (for example, 192.168.1.1)")
	case port.IsValid() && !port.Masked().Contains(g):
		return g, fmt.Errorf("the gateway must be in the subnet of this port, %s", port.Masked())
	case port.IsValid() && g == port.Addr():
		return g, errors.New("this is the address of this gateway. Type the address of the router")
	case port.IsValid() && port.Bits() <= 30 && (g == port.Masked().Addr() || g == broadcast(port)):
		return g, errors.New("this is the address or the broadcast address of the subnet, not the address of a router")
	}
	return g, nil
}

// Server checks a name server's address. Empty is allowed.
func Server(s string) (netip.Addr, error) {
	if strings.TrimSpace(s) == "" {
		return netip.Addr{}, nil
	}
	a, err := config.ParseNameServer(strings.TrimSpace(s))
	if err != nil || a.IsUnspecified() || a.IsMulticast() {
		return a, errors.New("this is not an IP address (for example, 192.168.1.1)")
	}
	return a, nil
}

// Address6 checks a fixed IPv6 address with its prefix length.
func Address6(s string, prefix int) (netip.Prefix, error) {
	a, err := config.ParseAddr(strings.TrimSpace(s))
	switch {
	case err != nil || !a.Is6() || a.Is4In6():
		return netip.Prefix{}, errors.New("this is not an IPv6 address (for example, 2001:db8::10)")
	case a.IsUnspecified(), a.IsLoopback(), a.IsMulticast(), a.IsLinkLocalUnicast():
		return netip.Prefix{}, errors.New("type an address of your network, not a link-local or special address")
	case prefix < 1 || prefix > 128:
		return netip.Prefix{}, errors.New("the prefix length is a number from 1 to 128, usually 64")
	}
	return netip.PrefixFrom(a, prefix), nil
}

// Gateway6 checks an IPv6 gateway: in the port's prefix, or link-local.
// Empty is allowed.
func Gateway6(s string, port netip.Prefix) (netip.Addr, error) {
	if strings.TrimSpace(s) == "" {
		return netip.Addr{}, nil
	}
	g, err := config.ParseAddr(strings.TrimSpace(s))
	switch {
	case err != nil || !g.Is6() || g.Is4In6():
		return g, errors.New("this is not an IPv6 address (for example, fe80::1)")
	case !g.IsLinkLocalUnicast() && port.IsValid() && !port.Masked().Contains(g):
		return g, fmt.Errorf("the gateway must be in %s, or a link-local address (fe80::...)", port.Masked())
	case port.IsValid() && g == port.Addr():
		return g, errors.New("this is the address of this gateway. Type the address of the router")
	}
	return g, nil
}

var reLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Host checks a host name: one part of a name, in lower case.
func Host(s string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(s))
	switch {
	case h == "":
		return h, errors.New("type a name for the gateway (for example, vpn1 or gw-london)")
	case strings.Contains(h, "."):
		return h, errors.New("type only the name, without dots. Type the domain in the Domain field")
	case !reLabel.MatchString(h):
		return h, errors.New("use only letters, digits and hyphens, up to 63 characters. The first and the last character cannot be a hyphen")
	}
	return h, nil
}

// Domain checks a domain name. Empty is allowed.
func Domain(s string) (string, error) {
	d := strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
	if d == "" {
		return "", nil
	}
	if len(d) > 253 {
		return d, errors.New("the domain name is too long. The maximum is 253 characters")
	}
	for _, part := range strings.Split(d, ".") {
		if !reLabel.MatchString(part) {
			return d, errors.New("use parts of letters, digits and hyphens, with dots between the parts (for example, example.com)")
		}
	}
	return d, nil
}

// TimeServer checks a time server: an address or a host name. Empty is
// allowed.
func TimeServer(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return s, nil
	}
	if d, err := Domain(s); err != nil || !strings.Contains(d, ".") {
		return s, errors.New("type an address or a full name (for example, ntp.example.com)")
	}
	return strings.ToLower(s), nil
}

// When reads the date and time typed, in the time zone.
func When(date, clock string, loc *time.Location) (time.Time, error) {
	t, err := time.ParseInLocation("2006-01-02 15:04", strings.TrimSpace(date)+" "+strings.TrimSpace(clock), loc)
	if err != nil {
		return t, errors.New("type the date as year-month-day (for example, 2026-11-29) and the time as hours:minutes (for example, 14:05)")
	}
	if t.Year() < 2025 || t.Year() > 2100 {
		return t, errors.New("this date is not possible")
	}
	return t, nil
}

// Password checks the administrator's new password and its repetition.
func Password(p, repeat string) error {
	if err := accounts.CheckPassword(p); err != nil {
		return err
	}
	if p != repeat {
		return errors.New("the two passwords are not the same")
	}
	return nil
}

// SSHKey checks the administrator's public key for SSH (D362). Empty is
// allowed: SSH lets nobody in then, and a key can be added later.
func SSHKey(s string) ([]sshkey.Key, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	k, err := sshkey.Parse(s)
	if err != nil {
		return nil, err
	}
	return []sshkey.Key{k}, nil
}

// LoginAdmin is the operating system's administrator the wizard makes,
// with the same name and password as the product's first account (D311).
const LoginAdmin = accounts.InitialName

// CreateAdmin makes the first account, admin, with the chosen password, in
// the account store of vgw-api, before vgw-api first starts (D305), with
// these SSH keys and no others. The store belongs to vgw-api's own user, as
// vgwd prepares it.
func CreateAdmin(ctx context.Context, lx *platform.Linux, password string, keys ...sshkey.Key) error {
	uid, gid, err := lx.ServiceUser(ctx, platform.UserAPI)
	if err != nil {
		return err
	}
	dir := lx.APIStateDir()
	if err := lx.OwnedDir(dir, uid, gid); err != nil {
		return err
	}
	path := filepath.Join(dir, "accounts.db")
	st, err := accounts.Open(path)
	if err != nil {
		return err
	}
	ferr := firstAccount(st, password, keys)
	if err := st.Close(); err != nil && ferr == nil {
		ferr = err
	}
	if ferr != nil {
		return ferr
	}
	for _, f := range []string{path, path + "-wal", path + "-shm"} {
		if err := os.Chown(f, int(uid), int(gid)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func firstAccount(st *accounts.Store, password string, keys []sshkey.Key) error {
	if err := st.First(password); err != nil {
		return err
	}
	// Those of a setup that was undone.
	old, err := st.Keys(accounts.InitialName)
	if err != nil {
		return err
	}
	for _, k := range old {
		if _, err := st.DeleteKey(accounts.InitialName, k.Fingerprint()); err != nil {
			return err
		}
	}
	for _, k := range keys {
		if err := st.AddKey(accounts.InitialName, k); err != nil {
			return err
		}
	}
	return nil
}

// Setup is the answers made into what the platform layer applies.
func (a Answers) Setup() (platform.MgmtSetup, error) {
	m := platform.MgmtSetup{DHCP: a.DHCP, V6: a.V6}
	if m.V6 == "" {
		m.V6 = V6Off
	}
	var err error
	if !a.DHCP {
		if m.Addr, err = Address(a.Address, a.Prefix); err != nil {
			return m, err
		}
		if m.Gateway, err = Gateway(a.Gateway, m.Addr); err != nil {
			return m, err
		}
	}
	if m.V6 == V6Static {
		if m.Addr6, err = Address6(a.Address6, a.Prefix6); err != nil {
			return m, err
		}
		if m.Gateway6, err = Gateway6(a.Gateway6, m.Addr6); err != nil {
			return m, err
		}
	}
	return m, nil
}

// Management is the host name and name servers, as the platform layer
// sets them.
func (a Answers) Management() platform.MgmtSettings {
	s := platform.MgmtSettings{Hostname: a.Host}
	for _, d := range a.DNS {
		if x, err := Server(d); err == nil && x.IsValid() {
			s.DNS = append(s.DNS, x)
		}
	}
	if a.Domain != "" {
		s.Search = []string{a.Domain}
	}
	return s
}
