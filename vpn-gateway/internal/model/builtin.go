// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package model

import "time"

func dur(d time.Duration) Duration { return Duration(d) }

var defaultDPD = DPD{Enabled: true, Interval: dur(10 * time.Second), Timeout: dur(30 * time.Second), Action: "restart"}

// BuiltinIKEProfiles are read-only templates (SPEC §3.1); users clone them.
func BuiltinIKEProfiles() []IKEProfile {
	base := func(name string) IKEProfile {
		return IKEProfile{Name: name, Version: 2, Lifetime: dur(8 * time.Hour), NATTraversal: true,
			Fragmentation: true, DPD: defaultDPD, Builtin: true}
	}
	def := base("p1-swanctl-tui-Default")
	def.Encryption, def.Integrity, def.DH = []string{"aes256"}, []string{"sha256"}, []string{"ecp256", "modp2048"}
	def.Comment = "swanctl-tui default: AES-256-CBC, SHA-256, group 19 / group 14; widely compatible"
	// Hybrid post-quantum: group20/21 plus ML-KEM-768 as an optional
	// additional key exchange (RFC 9370), so peers without it still connect.
	pq := base("p1-swanctl-tui-PQ-Hybrid")
	pq.Encryption, pq.Integrity, pq.DH = []string{"aes256gcm16"}, []string{"sha384"}, []string{"ecp384", "ecp521"}
	pq.AdditionalKE = []string{"mlkem768"}
	pq.Comment = "swanctl-tui hybrid post-quantum: AES-256-GCM, SHA-384 PRF, group 20 / 21 plus ML-KEM-768 (RFC 9370, optional: peers without it still connect)"
	return append([]IKEProfile{def, pq}, standardIKEProfiles(base)...)
}

// Standards profiles (D34): p1-/p2-<source>-<standard>. They follow the
// published suites; where a standard leaves something open (lifetimes,
// whether PFS is used) the comment says what was chosen. Certificate
// requirements (Suite B / CNSA: ECDSA P-256/P-384, CNSA 2.0: ML-DSA-87)
// are not part of a crypto profile.
func standardIKEProfiles(base func(string) IKEProfile) []IKEProfile {
	mk := func(name, comment string, enc, hash, dh, pq []string, pqRequired bool) IKEProfile {
		p := base(name)
		p.Encryption, p.Integrity, p.DH, p.AdditionalKE, p.PQRequired = enc, hash, dh, pq, pqRequired
		p.Comment = comment
		return p
	}
	return []IKEProfile{
		mk("p1-NSA-SuiteB-GCM-128", "NSA Suite B, RFC 6379 Suite-B-GCM-128: IKEv2 AES-128-CBC, HMAC-SHA-256 (PRF and integrity), 256-bit ECP. Superseded by CNSA",
			[]string{"aes128"}, []string{"sha256"}, []string{"ecp256"}, nil, false),
		mk("p1-NSA-SuiteB-GCM-256", "NSA Suite B, RFC 6379 Suite-B-GCM-256: IKEv2 AES-256-CBC, HMAC-SHA-384 (PRF and integrity), 384-bit ECP. Superseded by CNSA",
			[]string{"aes256"}, []string{"sha384"}, []string{"ecp384"}, nil, false),
		mk("p1-NSA-CNSA1-GCM-256", "NSA CNSA 1.0 (CNSSP 15), RFC 9206: AES-256-GCM, SHA-384 PRF, ECDH P-384 or DH 3072-bit (group 20, group 15)",
			[]string{"aes256gcm16"}, []string{"sha384"}, []string{"ecp384", "modp3072"}, nil, false),
		mk("p1-NSA-CNSA1-CBC-256", "NSA CNSA 1.0 (CNSSP 15), RFC 9206: AES-256-CBC with HMAC-SHA-384, ECDH P-384 or DH 3072-bit (group 20, group 15)",
			[]string{"aes256"}, []string{"sha384"}, []string{"ecp384", "modp3072"}, nil, false),
		mk("p1-NSA-CNSA2-GCM-256", "NSA CNSA 2.0: ML-KEM-1024 required, as an RFC 9370 additional key exchange after ECDH P-384 (the hybrid form for IKEv2), AES-256-GCM, SHA-384 PRF. Needs a strongSwan with ML-KEM",
			[]string{"aes256gcm16"}, []string{"sha384"}, []string{"ecp384"}, []string{"mlkem1024"}, true),
		mk("p1-IETF-RFC8247", "IETF RFC 8247 MUST/SHOULD for IKEv2: AES-GCM-16 and AES-CBC (128-bit), HMAC-SHA2-256 (PRF and integrity), group 19 and group 14",
			[]string{"aes128gcm16", "aes128"}, []string{"sha256"}, []string{"ecp256", "modp2048"}, nil, false),
		mk("p1-NIST-SP800-77r1", "NIST SP 800-77 Rev. 1 recommendations: AES-GCM (256, 128), SHA-384/SHA-256 PRF, ECDH P-384 / P-256",
			[]string{"aes256gcm16", "aes128gcm16"}, []string{"sha384", "sha256"}, []string{"ecp384", "ecp256"}, nil, false),
		mk("p1-BSI-TR02102-3", "BSI TR-02102-3 (Germany) recommendations: AES-GCM (256, 128), SHA-384/SHA-256 PRF, Brainpool P-384 / P-256 and NIST P-384 / P-256 (group 29, 28, 20, 19)",
			[]string{"aes256gcm16", "aes128gcm16"}, []string{"sha384", "sha256"}, []string{"ecp384bp", "ecp256bp", "ecp384", "ecp256"}, nil, false),
	}
}

// BuiltinIPsecProfiles are read-only templates (SPEC §3.1).
func BuiltinIPsecProfiles() []IPsecProfile {
	base := func(name string) IPsecProfile {
		return IPsecProfile{Name: name, Protocol: "esp", Lifetime: dur(time.Hour),
			AntiReplay: AntiReplay{Enabled: true, Window: 128}, CopyDF: true, CopyTOS: true, Builtin: true}
	}
	def := base("p2-swanctl-tui-Default")
	def.Encryption, def.Integrity, def.PFSDH = []string{"aes256"}, []string{"sha256"}, "ecp256"
	def.Comment = "swanctl-tui default: ESP AES-256-CBC with SHA-256, PFS group 19; widely compatible"
	return append([]IPsecProfile{def}, standardIPsecProfiles(base)...)
}

// standardIPsecProfiles pair with standardIKEProfiles. PFS uses the
// suite's IKE group: the standards name the groups, not whether rekeys
// redo the key exchange, and PFS is the stronger choice.
func standardIPsecProfiles(base func(string) IPsecProfile) []IPsecProfile {
	mk := func(name, comment string, enc, integ []string, pfs string) IPsecProfile {
		p := base(name)
		p.Encryption, p.Integrity, p.PFSDH, p.Comment = enc, integ, pfs, comment
		return p
	}
	return []IPsecProfile{
		mk("p2-NSA-SuiteB-GCM-128", "NSA Suite B, RFC 6379 Suite-B-GCM-128: ESP AES-128-GCM (16-octet ICV); PFS 256-bit ECP. Superseded by CNSA",
			[]string{"aes128gcm16"}, nil, "ecp256"),
		mk("p2-NSA-SuiteB-GCM-256", "NSA Suite B, RFC 6379 Suite-B-GCM-256: ESP AES-256-GCM (16-octet ICV); PFS 384-bit ECP. Superseded by CNSA",
			[]string{"aes256gcm16"}, nil, "ecp384"),
		mk("p2-NSA-CNSA1-GCM-256", "NSA CNSA 1.0, RFC 9206: ESP AES-256-GCM; PFS ECDH P-384",
			[]string{"aes256gcm16"}, nil, "ecp384"),
		mk("p2-NSA-CNSA1-CBC-256", "NSA CNSA 1.0, RFC 9206: ESP AES-256-CBC with HMAC-SHA-384; PFS ECDH P-384",
			[]string{"aes256"}, []string{"sha384"}, "ecp384"),
		mk("p2-NSA-CNSA2-GCM-256", "NSA CNSA 2.0: ESP AES-256-GCM; PFS ECDH P-384 (ML-KEM on rekeys is not configurable here yet: the IKE profile carries ML-KEM-1024)",
			[]string{"aes256gcm16"}, nil, "ecp384"),
		mk("p2-IETF-RFC8221", "IETF RFC 8221 MUST for ESP: AES-GCM-16 and AES-CBC with HMAC-SHA2-256 (128-bit keys); PFS group 19 (not specified by the RFC)",
			[]string{"aes128gcm16", "aes128"}, []string{"sha256"}, "ecp256"),
		mk("p2-NIST-SP800-77r1", "NIST SP 800-77 Rev. 1 recommendations: ESP AES-GCM (256, 128); PFS ECDH P-384",
			[]string{"aes256gcm16", "aes128gcm16"}, nil, "ecp384"),
		mk("p2-BSI-TR02102-3", "BSI TR-02102-3 (Germany) recommendations: ESP AES-GCM (256, 128); PFS Brainpool P-384 (group 29)",
			[]string{"aes256gcm16", "aes128gcm16"}, nil, "ecp384bp"),
	}
}

// Built-in profile names before D34, and what they became. References are
// migrated when a model is read (config.yaml, candidate, revisions, model
// files), unless the file defines a profile of that name itself. The old
// "suiteb-gcm-256" IKE profile used AES-GCM, which RFC 6379 Suite B does not
// (it specifies AES-CBC for IKE): it maps to CNSA 1.0's GCM profile.
var (
	LegacyIKEProfiles = map[string]string{
		"default":         "p1-swanctl-tui-Default",
		"suiteb-gcm-256":  "p1-NSA-CNSA1-GCM-256",
		"strong-pq-ready": "p1-swanctl-tui-PQ-Hybrid",
	}
	LegacyIPsecProfiles = map[string]string{
		"default":        "p2-swanctl-tui-Default",
		"suiteb-gcm-256": "p2-NSA-SuiteB-GCM-256",
	}
)

// MigrateBuiltinNames rewrites references to renamed built-in profiles.
func (m *Model) MigrateBuiltinNames() {
	for i := range m.Gateways {
		if n, ok := LegacyIKEProfiles[m.Gateways[i].IKEProfile]; ok && m.IKEProfile(m.Gateways[i].IKEProfile) == nil {
			m.Gateways[i].IKEProfile = n
		}
	}
	for i := range m.Tunnels {
		if n, ok := LegacyIPsecProfiles[m.Tunnels[i].IPsecProfile]; ok && m.IPsecProfile(m.Tunnels[i].IPsecProfile) == nil {
			m.Tunnels[i].IPsecProfile = n
		}
	}
}

// AddBuiltins adds every built-in profile whose name the model does not
// already define. A profile in the file with a built-in's name is the
// user's own and stays editable.
func (m *Model) AddBuiltins() {
	have := map[string]bool{}
	for _, p := range m.IKEProfiles {
		have[p.Name] = true
	}
	for _, p := range BuiltinIKEProfiles() {
		if !have[p.Name] {
			m.IKEProfiles = append(m.IKEProfiles, p)
		}
	}
	have = map[string]bool{}
	for _, p := range m.IPsecProfiles {
		have[p.Name] = true
	}
	for _, p := range BuiltinIPsecProfiles() {
		if !have[p.Name] {
			m.IPsecProfiles = append(m.IPsecProfiles, p)
		}
	}
}
