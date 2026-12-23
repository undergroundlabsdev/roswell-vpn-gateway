// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package model

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Level of a validation issue.
type Level int

const (
	Info Level = iota
	Warn
	Error // blocks saving the object and committing
)

// IKEv1Gone says why IKEv1 is refused (D328): strongSwan has none from
// 6.1.0, upstream and in Debian's packages.
const IKEv1Gone = "IKEv1 is not supported now, because strongSwan 6.1.0 and later do not have it"

func (l Level) String() string {
	return [...]string{"info", "warning", "error"}[l]
}

// Issue is one validation finding.
type Issue struct {
	Level Level
	Ref   Ref
	Field string
	Msg   string
	// Missing is the prerequisite object the issue is about, when one is
	// missing or not chosen (Name may be ""): the UI offers to create it.
	Missing Ref
}

func (i Issue) String() string {
	f := ""
	if i.Field != "" {
		f = " · " + i.Field
	}
	return fmt.Sprintf("%s %s%s: %s", i.Ref, i.Level, f, i.Msg)
}

var nameRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]{0,31}$`)

// CheckName validates an object name (SPEC §10).
func CheckName(name string) string {
	switch {
	case name == "":
		return "a name is necessary"
	case !nameRe.MatchString(name):
		return "must start with a letter or underscore, and then have letters, digits, _ or - (up to 32 characters)"
	}
	if _, _, ok := ParseProxyEntry(name); ok {
		return "must not have the format of an IP address"
	}
	return ""
}

type validator struct {
	m   *Model
	out []Issue
}

func (v *validator) add(l Level, r Ref, field, format string, a ...any) {
	v.out = append(v.out, Issue{Level: l, Ref: r, Field: field, Msg: fmt.Sprintf(format, a...)})
}

// FileBase sanitises a gateway name to the conf.d file base ([a-z0-9_-]).
func FileBase(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

var fqdnLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// CheckFQDN validates a hostname (RFC 1123).
func CheckFQDN(s string) string {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return "a hostname is necessary (up to 253 characters)"
	}
	for _, l := range strings.Split(s, ".") {
		if !fqdnLabel.MatchString(l) {
			return fmt.Sprintf("%q is not a valid hostname label", l)
		}
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "use an Address object for IP addresses"
	}
	return ""
}

func (v *validator) algs(r Ref, field string, cat []Alg, names []string) {
	seen := map[string]bool{}
	for _, n := range names {
		a, ok := FindAlg(cat, n)
		switch {
		case !ok:
			v.add(Error, r, field, "%q is not available. The gateway offers the algorithms that commercial gateways use: %s", n, strings.Join(catLabels(cat), ", "))
		case a.Weak:
			v.add(Warn, r, field, "%s is weak. Use it only if the peer supports no better algorithm", a.Label)
		}
		if seen[n] {
			v.add(Error, r, field, "%s is in the list two times", Label(n))
		}
		seen[n] = true
	}
}

func catLabels(cat []Alg) []string {
	var out []string
	for _, a := range cat {
		out = append(out, a.Label)
	}
	return out
}

// splitAEAD counts GCM and CBC ciphers. A profile may hold both: they
// become separate proposals (render).
func splitAEAD(enc []string) (aead, plain int) {
	for _, e := range enc {
		if IsAEAD(e) {
			aead++
		} else {
			plain++
		}
	}
	return
}

func (v *validator) ikeProfile(p *IKEProfile) {
	r := Ref{KindIKEProfile, p.Name}
	if len(p.Encryption) == 0 {
		v.add(Error, r, "Encryption", "select at least one encryption algorithm")
	}
	if len(p.DH) == 0 {
		v.add(Error, r, "DH Group", "select at least one DH group")
	}
	v.algs(r, "Encryption", Encryptions, p.Encryption)
	v.algs(r, "Authentication", Integrities, p.Integrity)
	v.algs(r, "PRF", PRFs, p.PRF)
	_, plain := splitAEAD(p.Encryption)
	v.algs(r, "DH Group", DHGroups, p.DH)
	v.algs(r, "Post-Quantum", PQKEMs, p.AdditionalKE)
	if p.PQRequired && len(p.AdditionalKE) == 0 {
		v.add(Error, r, "Post-Quantum", "the setting is required, but no ML-KEM method is selected")
	}
	switch {
	case plain > 0 && len(p.Integrity) == 0:
		v.add(Error, r, "Authentication", "select an authentication hash for the CBC ciphers")
	}
	// IKEv2 only (D328). A configuration of an earlier release that has
	// IKEv1 still runs as it is after an upgrade; it is refused at the
	// next commit.
	switch p.Version {
	case 2:
	case 1:
		v.add(Error, r, "IKE Version", IKEv1Gone+". Select IKEv2")
	case 0:
		v.add(Error, r, "IKE Version", "with IKEv2 preferred, a peer can fall back to IKEv1. "+IKEv1Gone+". Select IKEv2")
	default:
		v.add(Error, r, "IKE Version", "must be IKEv2")
	}
	if p.Lifetime.D() <= 0 {
		v.add(Error, r, "Lifetime", "a lifetime is necessary")
	}
	if p.Aggressive {
		v.add(Error, r, "Aggressive Mode", "aggressive mode exists only in IKEv1. "+IKEv1Gone)
	}
	if p.DPD.Enabled {
		if p.DPD.Interval.D() <= 0 {
			v.add(Error, r, "DPD", "when Dead Peer Detection is on, an interval is necessary")
		}
		switch p.DPD.Action {
		case "clear", "restart", "hold":
		default:
			v.add(Error, r, "DPD", "the action must be Clear, Restart or Hold")
		}
	}
}

func (v *validator) ipsecProfile(p *IPsecProfile) {
	r := Ref{KindIPsecProfile, p.Name}
	if p.LifeBytes > 0 || p.LifePackets > 0 {
		v.add(Warn, r, "Lifetime", "a lifesize (bytes/packets) is set in the model file, but an IPSec lifetime is now a time only. The gateway does not apply the lifesize. Save the profile to remove it")
	}
	switch p.Protocol {
	case "esp":
		if len(p.Encryption) == 0 {
			v.add(Error, r, "Encryption", "select at least one encryption algorithm")
		}
		if _, plain := splitAEAD(p.Encryption); plain > 0 && len(p.Integrity) == 0 {
			v.add(Error, r, "Authentication", "select an authentication hash for the CBC ciphers")
		}
	default: // AH (authentication only) is not supported (D29)
		v.add(Error, r, "Protocol", "only ESP is supported (AH does not encrypt)")
	}
	v.algs(r, "Encryption", Encryptions, p.Encryption)
	v.algs(r, "Authentication", Integrities, p.Integrity)
	if p.PFSDH != "" {
		v.algs(r, "PFS DH Group", DHGroups, []string{p.PFSDH})
	}
	// The post-quantum key exchange of a rekey follows the PFS group
	// (RFC 9370, D333): the methods the IKE profile offers.
	v.algs(r, "Post-Quantum", PQKEMs, p.AdditionalKE)
	switch {
	case p.PQRequired && len(p.AdditionalKE) == 0:
		v.add(Error, r, "Post-Quantum", "the setting is required, but no ML-KEM method is selected")
	case len(p.AdditionalKE) > 0 && p.PFSDH == "":
		v.add(Error, r, "Post-Quantum", "select a group for new keys (PFS). The post-quantum key exchange comes after it")
	}
	if p.Lifetime.D() <= 0 {
		v.add(Error, r, "Lifetime", "a lifetime is necessary")
	}
	// Up to 4096: the window the gateway gives every built-in profile
	// (D96), and that a retired built-in's copy keeps (D333).
	if p.AntiReplay.Enabled && (p.AntiReplay.Window < 32 || p.AntiReplay.Window > 4096) {
		v.add(Error, r, "Anti-Replay", "the window must be 32 to 4096")
	}
	if !p.AntiReplay.Enabled {
		v.add(Warn, r, "Anti-Replay", "replay protection is disabled")
	}
	switch p.DSCP {
	case "", "out", "in", "yes", "no":
	default:
		v.add(Error, r, "DSCP", "must be out, in, yes or no")
	}
}

// ResolvePeer returns the address or hostname a peer entry stands for.
func (m *Model) ResolvePeer(peer string) (value string, isFQDN bool, err error) {
	switch {
	case peer == "dynamic":
		return "%any", false, nil
	case IsRawAddress(peer):
		a, err := netip.ParseAddr(strings.Trim(peer, "[]"))
		if err != nil {
			return "", false, fmt.Errorf("%q is not an IPv4/IPv6 address", peer)
		}
		return a.String(), false, nil
	}
	if a := m.Address(peer); a != nil {
		p, _, ok := ParseProxyEntry(a.Value)
		if !ok || p.Bits() != p.Addr().BitLen() {
			return "", false, fmt.Errorf("Address %s is a network. A peer must be a single host", peer)
		}
		return p.Addr().String(), false, nil
	}
	if f := m.FQDN(peer); f != nil {
		return f.Value, true, nil
	}
	return "", false, fmt.Errorf("no Address or FQDN object named %q", peer)
}

// ResolveProxy returns the traffic selector for one Proxy ID entry.
func (m *Model) ResolveProxy(entry string) (string, error) {
	if IsRawAddress(entry) {
		p, suffix, ok := ParseProxyEntry(entry)
		if !ok {
			return "", fmt.Errorf("%q is not an IPv4/IPv6 address or CIDR", entry)
		}
		if p.Bits() == p.Addr().BitLen() && !strings.Contains(entry, "/") {
			return p.Addr().String() + suffix, nil
		}
		return p.String() + suffix, nil
	}
	if m.FQDN(entry) != nil {
		return "", fmt.Errorf("FQDN %s cannot be a Proxy ID. A Proxy ID must be an IP prefix", entry)
	}
	a := m.Address(entry)
	if a == nil {
		return "", fmt.Errorf("no Address object named %q", entry)
	}
	return a.Value, nil
}

// CheckIKEProfile checks one IKE Crypto Profile by itself: its algorithms,
// lifetime and options. Whether this strongSwan supports the algorithms
// is not checked here.
func CheckIKEProfile(p *IKEProfile) []Issue {
	v := &validator{m: &Model{}}
	v.ikeProfile(p)
	return v.out
}

// CheckIPsecProfile checks one IPSec Crypto Profile by itself.
func CheckIPsecProfile(p *IPsecProfile) []Issue {
	v := &validator{m: &Model{}}
	v.ipsecProfile(p)
	return v.out
}
