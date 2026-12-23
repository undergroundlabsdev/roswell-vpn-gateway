// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package model

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func loadConformance(t *testing.T) *Model {
	t.Helper()
	data, err := os.ReadFile("../../conformance/psk-ikev2.model.yaml")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestParseConformanceExample(t *testing.T) {
	m := loadConformance(t)
	g := m.Gateway("aws-use1-1")
	if g == nil || !g.IsEnabled() || g.PeerAddress != "aws_use1_t1" || g.Auth.PSK == "" {
		t.Fatalf("gateway = %+v", g)
	}
	p := m.IKEProfile("default") // the file's own profile of that name
	if p == nil || p.Builtin || p.Lifetime.D() != 8*time.Hour || p.DPD.Interval.D() != 10*time.Second {
		t.Fatalf("file's own 'default' profile = %+v", p)
	}
	if b := m.IKEProfile("p1-NSA-CNSA1-GCM-256"); b == nil || !b.Builtin {
		t.Errorf("built-ins not added")
	}
	tu := m.Tunnel("aws-use1-1-t1")
	if tu == nil || len(tu.ProxyIDLocal) != 0 || tu.TunnelInterface != "xfrm-1" {
		t.Errorf("tunnel = %+v", tu)
	}
	issues := profileIssues(m)
	if hasErrors(issues) {
		t.Errorf("conformance model has errors: %v", issues)
	}
}

func TestRoundTrip(t *testing.T) {
	m := loadConformance(t)
	m.Extra = map[string]any{"x-other-tool": map[string]any{"k": "v"}}
	data, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "p1-NSA-CNSA1-GCM-256") {
		t.Errorf("built-in profiles must not be written:\n%s", data)
	}
	back, err := Parse(data)
	if err != nil {
		t.Fatalf("re-parse: %v\n%s", err, data)
	}
	again, _ := back.Marshal()
	if string(again) != string(data) {
		t.Errorf("not stable across a round trip:\n%s\n---\n%s", data, again)
	}
	if back.Extra["x-other-tool"] == nil {
		t.Errorf("x- extension lost")
	}
}

func TestParseRejects(t *testing.T) {
	if _, err := Parse([]byte("schema_version: 1\nbogus: 1\n")); err == nil || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("unknown key not rejected: %v", err)
	}
	if _, err := Parse([]byte("schema_version: 99\n")); !errors.Is(err, ErrNewerSchema) {
		t.Errorf("newer schema: %v", err)
	}
	if _, err := Parse([]byte("addresses: []\n")); err == nil {
		t.Errorf("missing schema_version accepted")
	}
}

func TestCloneIsDeep(t *testing.T) {
	m := loadConformance(t)
	c := m.Clone()
	c.Gateways[0].Auth.PSK = "changed"
	c.Tunnels[0].ProxyIDLocal = append(c.Tunnels[0].ProxyIDLocal, "10.0.0.0/8")
	if m.Gateways[0].Auth.PSK == "changed" || len(m.Tunnels[0].ProxyIDLocal) != 0 {
		t.Errorf("clone shares data with the original")
	}
	if !c.IKEProfile("p1-Roswell-PQ-Hybrid").Builtin {
		t.Errorf("clone lost built-in flags")
	}
}

func TestCheckName(t *testing.T) {
	for _, ok := range []string{"aws_use1", "_x", "A-1", strings.Repeat("a", 32)} {
		if msg := CheckName(ok); msg != "" {
			t.Errorf("%q rejected: %s", ok, msg)
		}
	}
	for _, bad := range []string{"", "1abc", "-a", "a b", "a.b", "fe80::1", strings.Repeat("a", 33), "10.0.0.0/8"} {
		if CheckName(bad) == "" {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"8h": 8 * time.Hour, "30m": 30 * time.Minute, "1d": 24 * time.Hour, "90": 90 * time.Second, "1h30m": 90 * time.Minute,
	} {
		d, err := ParseDuration(in)
		if err != nil || d.D() != want {
			t.Errorf("ParseDuration(%q) = %v, %v", in, d.D(), err)
		}
	}
	for d, want := range map[time.Duration]string{8 * time.Hour: "8h", 48 * time.Hour: "2d", 90 * time.Minute: "90m", 10 * time.Second: "10s"} {
		if got := Duration(d).String(); got != want {
			t.Errorf("%v.String() = %s, want %s", d, got, want)
		}
	}
	if _, err := ParseDuration("soon"); err == nil {
		t.Errorf("bad duration accepted")
	}
}

func TestIsRawAddress(t *testing.T) {
	for s, want := range map[string]bool{"10.0.0.1": true, "[2001:db8::1]": true, "fe80::1": true, "fe": false, "hq_lan": false, "": false} {
		if got := IsRawAddress(s); got != want {
			t.Errorf("IsRawAddress(%q) = %v", s, got)
		}
	}
}

// has reports whether issues contain one for ref whose message contains sub.
func has(issues []Issue, r Ref, level Level, sub string) bool {
	for _, i := range issues {
		if i.Ref == r && i.Level == level && strings.Contains(i.Msg, sub) {
			return true
		}
	}
	return false
}

func TestValidateProfiles(t *testing.T) {
	m := New()
	add := func(p IKEProfile) Ref {
		p.Version, p.Lifetime = 2, Duration(time.Hour)
		m.IKEProfiles = append(m.IKEProfiles, p)
		return Ref{KindIKEProfile, p.Name}
	}
	// GCM and CBC together are fine (two proposals); the hash serves both.
	mixed := add(IKEProfile{Name: "mixed", Encryption: []string{"aes256gcm16", "aes256"}, Integrity: []string{"sha256"}, DH: []string{"ecp256"}})
	cbc := add(IKEProfile{Name: "cbc-no-hash", Encryption: []string{"aes256"}, DH: []string{"ecp256"}})
	gcm := add(IKEProfile{Name: "gcm-no-hash", Encryption: []string{"aes256gcm16"}, DH: []string{"ecp256"}})
	odd := add(IKEProfile{Name: "odd", Encryption: []string{"chacha20poly1305", "3des"}, Integrity: []string{"sha1"}, DH: []string{"modp1024", "modp2048s256"}})
	pqV1 := add(IKEProfile{Name: "pq-v1", Encryption: []string{"aes256"}, Integrity: []string{"sha256"}, DH: []string{"ecp384"}, AdditionalKE: []string{"mlkem768"}})
	m.IKEProfiles[len(m.IKEProfiles)-1].Version = 1
	pqReq := add(IKEProfile{Name: "pq-req", Encryption: []string{"aes256"}, Integrity: []string{"sha256"}, DH: []string{"ecp384"}, PQRequired: true})
	issues := profileIssues(m)
	if hasErrors(issuesFor(issues, mixed)) {
		t.Errorf("GCM+CBC profile rejected: %v", issuesFor(issues, mixed))
	}
	if !has(issues, cbc, Error, "authentication hash for the CBC") {
		t.Errorf("CBC without a hash accepted")
	}
	// GCM needs no hash of its own: its Suite B hash is the PRF (D33).
	if hasErrors(issuesFor(issues, gcm)) {
		t.Errorf("GCM-only profile refused: %v", issuesFor(issues, gcm))
	}
	if got := AutoHashes([]string{"aes256gcm16", "aes256", "aes128gcm16", "aes256gcm16"}); len(got) != 2 || got[0] != "sha384" || got[1] != "sha256" {
		t.Errorf("AutoHashes = %v", got)
	}
	// Deprecated and non-commercial algorithms are refused (D28).
	for _, want := range []string{`"chacha20poly1305" is not available`, `"3des" is not available`, `"sha1" is not available`,
		`"modp1024" is not available`, `"modp2048s256" is not available`} {
		if !has(issues, odd, Error, want) {
			t.Errorf("missing %q in %v", want, issuesFor(issues, odd))
		}
	}
	// IKEv1 is refused as a whole (D328), with or without ML-KEM.
	if !has(issues, pqV1, Error, IKEv1Gone) {
		t.Errorf("ML-KEM with IKEv1 accepted")
	}
	if !has(issues, pqReq, Error, "no ML-KEM method") {
		t.Errorf("PQ required without a method accepted")
	}
	for _, b := range BuiltinIKEProfiles() {
		if hasErrors(issuesFor(issues, Ref{KindIKEProfile, b.Name})) {
			t.Errorf("built-in %s has errors", b.Name)
		}
	}
	for _, b := range BuiltinIPsecProfiles() {
		if hasErrors(issuesFor(issues, Ref{KindIPsecProfile, b.Name})) {
			t.Errorf("built-in %s has errors", b.Name)
		}
	}
}

func TestCommercialNames(t *testing.T) {
	for kw, want := range map[string]string{"aes256gcm16": "aes-256-gcm", "aes128": "aes-128-cbc", "sha384": "sha384",
		"modp2048": "group14", "ecp256": "group19", "ecp521": "group21", "ecp512bp": "group30", "curve25519": "group31", "modp8192": "group18",
		"mlkem1024": "ml-kem-1024", "modp1024": "modp1024", "unknownalg": "unknownalg"} {
		if got := Label(kw); got != want {
			t.Errorf("Label(%s) = %s, want %s", kw, got, want)
		}
	}
	if got := DisplayProposal("aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048"); got != "aes-256-gcm / sha384 (PRF) / group20  |  aes-256-cbc / sha256 / group14" {
		t.Errorf("DisplayProposal = %q", got)
	}
	if got := DisplayProposal("aes256gcm16-prfsha384-ecp384-ke1_mlkem768-ke1_none"); got != "aes-256-gcm / sha384 (PRF) / group20 + ml-kem-768 (optional)" {
		t.Errorf("DisplayProposal PQ = %q", got)
	}
	// Nothing deprecated (RFC 8247 / 8221) and no ChaCha20 (D28).
	for _, cat := range [][]Alg{Encryptions, Integrities, PRFs, DHGroups, PQKEMs} {
		for _, a := range cat {
			if a.Weak {
				t.Errorf("%s is marked weak; deprecated algorithms are not offered", a.Name)
			}
			for _, banned := range []string{"gcm12", "gcm8", "ctr", "ccm", "chacha", "xcbc", "3des", "md5", "sha1", "modp768", "modp1024", "modp1536", "modp2048s", "ecp192", "ecp224"} {
				if strings.Contains(a.Name, banned) {
					t.Errorf("%s is offered", a.Name)
				}
			}
		}
	}
}

// D34: references to the old built-in names are migrated on load; a file's
// own profile of such a name is left alone.
func TestLegacyBuiltinNamesMigrate(t *testing.T) {
	data := []byte(`schema_version: 1
ike_profiles:
  - {name: default, version: 2, encryption: [aes128], integrity: [sha256], dh: [ecp256], lifetime: 8h}
gateways:
  - {name: a, local_address: {ip: 203.0.113.1}, peer_address: 198.51.100.1, ike_profile: suiteb-gcm-256, auth: {local: {method: psk}, peer: {method: psk}, psk: x}}
  - {name: b, local_address: {ip: 203.0.113.1}, peer_address: 198.51.100.2, ike_profile: default, auth: {local: {method: psk}, peer: {method: psk}, psk: x}}
  - {name: c, local_address: {ip: 203.0.113.1}, peer_address: 198.51.100.3, ike_profile: strong-pq-ready, auth: {local: {method: psk}, peer: {method: psk}, psk: x}}
tunnels:
  - {name: t1, gateway: a, ipsec_profile: default, tunnel_interface: x1, proxy_id_local: [], proxy_id_remote: [], negotiation: initiate}
  - {name: t2, gateway: a, ipsec_profile: suiteb-gcm-256, tunnel_interface: x2, proxy_id_local: [], proxy_id_remote: [], negotiation: initiate}
`)
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	for gw, want := range map[string]string{"a": "p1-NSA-CNSA1-GCM-256", "b": "default", "c": "p1-Roswell-PQ-Hybrid"} {
		if got := m.Gateway(gw).IKEProfile; got != want {
			t.Errorf("gateway %s: %s, want %s", gw, got, want)
		}
	}
	for tu, want := range map[string]string{"t1": "p2-Roswell-Default", "t2": "p2-NSA-SuiteB-GCM-256"} {
		if got := m.Tunnel(tu).IPsecProfile; got != want {
			t.Errorf("tunnel %s: %s, want %s", tu, got, want)
		}
	}
	// Suite B is retired (D333): the old name ends at the model's own copy.
	if p := m.IPsecProfile("p2-NSA-SuiteB-GCM-256"); p == nil || p.Builtin || p.PFSDH != "ecp384" {
		t.Errorf("retired profile: %+v", p)
	}
	// Every legacy name leads to a built-in or to a retired profile.
	known := map[string]bool{}
	for _, p := range BuiltinIKEProfiles() {
		known["ike "+p.Name] = true
	}
	for _, p := range RetiredIKEProfiles() {
		known["ike "+p.Name] = true
	}
	for _, p := range BuiltinIPsecProfiles() {
		known["esp "+p.Name] = true
	}
	for _, p := range RetiredIPsecProfiles() {
		known["esp "+p.Name] = true
	}
	for old, n := range LegacyIKEProfiles {
		if !known["ike "+n] {
			t.Errorf("IKE %s leads to %s, which is neither built in nor retired", old, n)
		}
	}
	for old, n := range LegacyIPsecProfiles {
		if !known["esp "+n] {
			t.Errorf("IPSec %s leads to %s, which is neither built in nor retired", old, n)
		}
	}
	for _, b := range BuiltinIKEProfiles() {
		if !strings.HasPrefix(b.Name, "p1-") || b.Comment == "" {
			t.Errorf("built-in %q does not follow p1-<source>-<name> or has no source", b.Name)
		}
	}
	for _, b := range BuiltinIPsecProfiles() {
		if !strings.HasPrefix(b.Name, "p2-") || b.Comment == "" {
			t.Errorf("built-in %q does not follow p2-<source>-<name> or has no source", b.Name)
		}
	}
}

func TestDefaultProxyID(t *testing.T) {
	for fam, want := range map[string]string{"": "0.0.0.0/0 ::/0", "dual": "0.0.0.0/0 ::/0", "ipv4": "0.0.0.0/0", "ipv6": "::/0"} {
		got := DefaultProxyID(fam)
		s := got[0]
		if len(got) > 1 {
			s += " " + got[1]
		}
		if s != want {
			t.Errorf("%q: %v", fam, got)
		}
	}
}

// profileIssues checks every profile of m by itself, as the gateway does.
func profileIssues(m *Model) []Issue {
	var out []Issue
	for i := range m.IKEProfiles {
		out = append(out, CheckIKEProfile(&m.IKEProfiles[i])...)
	}
	for i := range m.IPsecProfiles {
		out = append(out, CheckIPsecProfile(&m.IPsecProfiles[i])...)
	}
	return out
}

func issuesFor(issues []Issue, r Ref) []Issue {
	var out []Issue
	for _, i := range issues {
		if i.Ref == r {
			out = append(out, i)
		}
	}
	return out
}

func hasErrors(issues []Issue) bool {
	for _, i := range issues {
		if i.Level == Error {
			return true
		}
	}
	return false
}

// IKEv1 is refused (D328): strongSwan has none from 6.1.0. So is "IKEv2
// preferred", which lets a peer fall back to it, and aggressive mode,
// which only IKEv1 has.
func TestIKEv1IsRefused(t *testing.T) {
	base := func() IKEProfile {
		p := BuiltinIKEProfiles()[0]
		p.Name = "p1-test"
		return p
	}
	for _, tc := range []struct {
		name  string
		edit  func(*IKEProfile)
		field string
	}{
		{"IKEv1", func(p *IKEProfile) { p.Version = 1 }, "IKE Version"},
		{"IKEv2 preferred", func(p *IKEProfile) { p.Version = 0 }, "IKE Version"},
		{"aggressive mode", func(p *IKEProfile) { p.Version = 1; p.Aggressive = true }, "Aggressive Mode"},
	} {
		p := base()
		tc.edit(&p)
		found := false
		for _, i := range CheckIKEProfile(&p) {
			if i.Level == Error && i.Field == tc.field && strings.Contains(i.Msg, IKEv1Gone) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: not refused: %+v", tc.name, CheckIKEProfile(&p))
		}
	}
	p := base()
	for _, i := range CheckIKEProfile(&p) {
		if i.Level == Error {
			t.Errorf("IKEv2 refused: %+v", i)
		}
	}
}

// D333: the built-ins are IKEv2 profiles without IKEv1's DPD timeout,
// named after this product, and Suite B is no longer among them; no
// comment speaks of IKEv1, of the baseline project or of a strongSwan
// without ML-KEM.
func TestBuiltinsOfNow(t *testing.T) {
	names := map[string]bool{}
	for _, p := range BuiltinIKEProfiles() {
		names[p.Name] = true
		if p.Version != 2 || p.DPD.Timeout != 0 || !p.DPD.Enabled || p.DPD.Interval.D() != 10*time.Second {
			t.Errorf("%s: version %d, DPD %+v", p.Name, p.Version, p.DPD)
		}
		for _, w := range []string{"IKEv1", "swanctl-tui", "Needs a strongSwan", "Suite B", "SuiteB"} {
			if strings.Contains(p.Comment, w) || strings.Contains(p.Name, w) {
				t.Errorf("%s says %q: %s", p.Name, w, p.Comment)
			}
		}
	}
	for _, p := range BuiltinIPsecProfiles() {
		names[p.Name] = true
		for _, w := range []string{"IKEv1", "swanctl-tui", "not configurable", "Suite B", "SuiteB"} {
			if strings.Contains(p.Comment, w) || strings.Contains(p.Name, w) {
				t.Errorf("%s says %q: %s", p.Name, w, p.Comment)
			}
		}
	}
	for _, want := range []string{"p1-Roswell-Default", "p1-Roswell-PQ-Hybrid", "p2-Roswell-Default", "p1-NSA-CNSA2-GCM-256", "p2-NSA-CNSA2-GCM-256"} {
		if !names[want] {
			t.Errorf("no built-in %s", want)
		}
	}
	for _, p := range RetiredIKEProfiles() {
		if names[p.Name] || p.Builtin || !strings.Contains(p.Comment, "The gateway does not offer it now") || p.DPD.Timeout != 0 {
			t.Errorf("retired %s: %+v", p.Name, p)
		}
	}
	for _, p := range RetiredIPsecProfiles() {
		if names[p.Name] || p.Builtin || !strings.Contains(p.Comment, "The gateway does not offer it now") {
			t.Errorf("retired %s: %+v", p.Name, p)
		}
	}
	// CNSA 2.0's rekeys redo the hybrid key exchange, ML-KEM-1024 required.
	for _, p := range BuiltinIPsecProfiles() {
		if p.Name == "p2-NSA-CNSA2-GCM-256" && (p.PFSDH != "ecp384" || len(p.AdditionalKE) != 1 || p.AdditionalKE[0] != "mlkem1024" || !p.PQRequired ||
			!strings.Contains(p.Comment, "ML-KEM-1024 is necessary")) {
			t.Errorf("CNSA 2.0 IPSec profile: %+v", p)
		}
	}
}

// D333: a model that names a retired built-in gets it as its own, with the
// settings it had, once however many name it; one that defines a profile
// of that name keeps its own.
func TestRetiredBuiltinsBecomeTheModelsOwn(t *testing.T) {
	data := []byte(`schema_version: 1
ike_profiles:
  - {name: p1-NSA-SuiteB-GCM-256, version: 2, encryption: [aes128gcm16], integrity: [sha256], dh: [ecp256], lifetime: 1h}
gateways:
  - {name: a, local_address: {ip: 203.0.113.1}, peer_address: 198.51.100.1, ike_profile: p1-NSA-SuiteB-GCM-128, auth: {local: {method: psk}, peer: {method: psk}, psk: x}}
  - {name: b, local_address: {ip: 203.0.113.1}, peer_address: 198.51.100.2, ike_profile: p1-NSA-SuiteB-GCM-128, auth: {local: {method: psk}, peer: {method: psk}, psk: x}}
  - {name: c, local_address: {ip: 203.0.113.1}, peer_address: 198.51.100.3, ike_profile: p1-NSA-SuiteB-GCM-256, auth: {local: {method: psk}, peer: {method: psk}, psk: x}}
tunnels:
  - {name: t1, gateway: a, ipsec_profile: p2-NSA-SuiteB-GCM-128, tunnel_interface: x1, proxy_id_local: [], proxy_id_remote: [], negotiation: initiate}
`)
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, p := range m.IKEProfiles {
		if p.Name == "p1-NSA-SuiteB-GCM-128" {
			count++
			if p.Builtin || p.Version != 2 || strings.Join(p.Encryption, ",") != "aes128" || strings.Join(p.Integrity, ",") != "sha256" ||
				strings.Join(p.DH, ",") != "ecp256" || p.Lifetime.D() != 8*time.Hour || !p.DPD.Enabled || p.DPD.Action != "restart" {
				t.Errorf("retired copy: %+v", p)
			}
		}
	}
	if count != 1 {
		t.Errorf("%d copies of p1-NSA-SuiteB-GCM-128", count)
	}
	if p := m.IKEProfile("p1-NSA-SuiteB-GCM-256"); p == nil || strings.Join(p.Encryption, ",") != "aes128gcm16" {
		t.Errorf("the model's own profile was replaced: %+v", p)
	}
	if p := m.IPsecProfile("p2-NSA-SuiteB-GCM-128"); p == nil || p.Builtin || strings.Join(p.Encryption, ",") != "aes128gcm16" || p.PFSDH != "ecp256" ||
		p.Lifetime.D() != time.Hour || p.AntiReplay.Window != 128 || !p.CopyDF || !p.CopyTOS {
		t.Errorf("retired IPSec copy: %+v", p)
	}
	if m.IPsecProfile("p2-NSA-SuiteB-GCM-256") != nil {
		t.Error("a retired profile that nothing names was added")
	}
	out, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "name: p1-NSA-SuiteB-GCM-128") || !strings.Contains(string(out), "name: p2-NSA-SuiteB-GCM-128") {
		t.Errorf("the copies are not written as the model's own:\n%s", out)
	}
}

// D333: an IPSec Crypto Profile may add a post-quantum key exchange to the
// PFS group of its rekeys: the methods offered for IKE, after a PFS group.
func TestIPsecPostQuantum(t *testing.T) {
	ok := IPsecProfile{Name: "p2-pq", Protocol: "esp", Encryption: []string{"aes256gcm16"}, PFSDH: "ecp384", AdditionalKE: []string{"mlkem1024"}, PQRequired: true,
		Lifetime: Duration(time.Hour), AntiReplay: AntiReplay{Enabled: true, Window: 128}}
	for _, i := range CheckIPsecProfile(&ok) {
		if i.Level == Error {
			t.Errorf("refused: %s", i)
		}
	}
	for _, tc := range []struct {
		name, want string
		edit       func(*IPsecProfile)
	}{
		{"no PFS group", "select a group for new keys (PFS)", func(p *IPsecProfile) { p.PFSDH = "" }},
		{"required without a method", "no ML-KEM method", func(p *IPsecProfile) { p.AdditionalKE = nil }},
		{"not a post-quantum method", `"ecp256" is not available`, func(p *IPsecProfile) { p.AdditionalKE = []string{"ecp256"} }},
		{"twice", "in the list two times", func(p *IPsecProfile) { p.AdditionalKE = []string{"mlkem768", "mlkem768"} }},
	} {
		p := ok
		tc.edit(&p)
		found := false
		for _, i := range CheckIPsecProfile(&p) {
			if i.Level == Error && i.Field == "Post-Quantum" && strings.Contains(i.Msg, tc.want) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: not refused: %v", tc.name, CheckIPsecProfile(&p))
		}
	}
}
