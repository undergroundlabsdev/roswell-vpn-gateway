// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package model

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

func dur(d time.Duration) Duration { return Duration(d) }

// defaultDPD is the built-ins' dead peer detection. It has no timeout:
// that is IKEv1's; IKEv2 gives up through its retransmissions (D333).
var defaultDPD = DPD{Enabled: true, Interval: dur(10 * time.Second), Action: "restart"}

func ikeBase(name string) IKEProfile {
	return IKEProfile{Name: name, Version: 2, Lifetime: dur(8 * time.Hour), NATTraversal: true,
		Fragmentation: true, DPD: defaultDPD, Builtin: true}
}

func ipsecBase(name string) IPsecProfile {
	return IPsecProfile{Name: name, Protocol: "esp", Lifetime: dur(time.Hour),
		AntiReplay: AntiReplay{Enabled: true, Window: 128}, CopyDF: true, CopyTOS: true, Builtin: true}
}

func mkIKE(name, comment string, enc, hash, dh, pq []string, pqRequired bool) IKEProfile {
	p := ikeBase(name)
	p.Encryption, p.Integrity, p.DH, p.AdditionalKE, p.PQRequired = enc, hash, dh, pq, pqRequired
	p.Comment = comment
	return p
}

func mkIPsec(name, comment string, enc, integ []string, pfs string) IPsecProfile {
	p := ipsecBase(name)
	p.Encryption, p.Integrity, p.PFSDH, p.Comment = enc, integ, pfs, comment
	return p
}

// BuiltinIKEProfiles are read-only templates (SPEC §5); users clone them.
func BuiltinIKEProfiles() []IKEProfile {
	def := mkIKE("p1-Roswell-Default", "Roswell default: AES-256-CBC, SHA-256, group 19 / group 14. Most peers accept it",
		[]string{"aes256"}, []string{"sha256"}, []string{"ecp256", "modp2048"}, nil, false)
	// Hybrid post-quantum: group20/21 plus ML-KEM-768 as an optional
	// additional key exchange (RFC 9370), so peers without it still connect.
	pq := mkIKE("p1-Roswell-PQ-Hybrid", "Roswell hybrid post-quantum: AES-256-GCM, SHA-384 PRF, group 20 / 21 plus ML-KEM-768 (RFC 9370). ML-KEM is optional: peers without it can also connect",
		[]string{"aes256gcm16"}, []string{"sha384"}, []string{"ecp384", "ecp521"}, []string{"mlkem768"}, false)
	return append([]IKEProfile{def, pq}, standardIKEProfiles()...)
}

// Standards profiles (D34): p1-/p2-<source>-<standard>. They follow the
// published suites; where a standard leaves something open (lifetimes,
// whether PFS is used) the comment says what was chosen. Certificate
// requirements (CNSA 1.0: ECDSA P-384 or RSA 3072, CNSA 2.0: ML-DSA-87)
// are not part of a crypto profile.
func standardIKEProfiles() []IKEProfile {
	return []IKEProfile{
		mkIKE("p1-NSA-CNSA1-GCM-256", "NSA CNSA 1.0 (CNSSP 15), RFC 9206: AES-256-GCM, SHA-384 PRF, ECDH P-384 or DH 3072-bit (group 20, group 15)",
			[]string{"aes256gcm16"}, []string{"sha384"}, []string{"ecp384", "modp3072"}, nil, false),
		mkIKE("p1-NSA-CNSA1-CBC-256", "NSA CNSA 1.0 (CNSSP 15), RFC 9206: AES-256-CBC with HMAC-SHA-384, ECDH P-384 or DH 3072-bit (group 20, group 15)",
			[]string{"aes256"}, []string{"sha384"}, []string{"ecp384", "modp3072"}, nil, false),
		mkIKE("p1-NSA-CNSA2-GCM-256", "NSA CNSA 2.0: AES-256-GCM, SHA-384 PRF, ECDH P-384 and then ML-KEM-1024 as an RFC 9370 additional key exchange (the hybrid form for IKEv2). ML-KEM-1024 is necessary",
			[]string{"aes256gcm16"}, []string{"sha384"}, []string{"ecp384"}, []string{"mlkem1024"}, true),
		mkIKE("p1-IETF-RFC8247", "IETF RFC 8247 MUST/SHOULD for IKEv2: AES-GCM-16 and AES-CBC (128-bit), HMAC-SHA2-256 (PRF and integrity), group 19 and group 14",
			[]string{"aes128gcm16", "aes128"}, []string{"sha256"}, []string{"ecp256", "modp2048"}, nil, false),
		mkIKE("p1-NIST-SP800-77r1", "NIST SP 800-77 Rev. 1 recommendations: AES-GCM (256, 128), SHA-384/SHA-256 PRF, ECDH P-384 / P-256",
			[]string{"aes256gcm16", "aes128gcm16"}, []string{"sha384", "sha256"}, []string{"ecp384", "ecp256"}, nil, false),
		mkIKE("p1-BSI-TR02102-3", "BSI TR-02102-3 (Germany) recommendations: AES-GCM (256, 128), SHA-384/SHA-256 PRF, Brainpool P-384 / P-256 and NIST P-384 / P-256 (group 29, 28, 20, 19)",
			[]string{"aes256gcm16", "aes128gcm16"}, []string{"sha384", "sha256"}, []string{"ecp384bp", "ecp256bp", "ecp384", "ecp256"}, nil, false),
	}
}

// BuiltinIPsecProfiles are read-only templates (SPEC §5).
func BuiltinIPsecProfiles() []IPsecProfile {
	def := mkIPsec("p2-Roswell-Default", "Roswell default: ESP AES-256-CBC with SHA-256, PFS group 19. Most peers accept it",
		[]string{"aes256"}, []string{"sha256"}, "ecp256")
	return append([]IPsecProfile{def}, standardIPsecProfiles()...)
}

// standardIPsecProfiles pair with standardIKEProfiles. PFS uses the
// suite's IKE group: the standards name the groups, not whether rekeys
// redo the key exchange, and PFS is the stronger choice.
func standardIPsecProfiles() []IPsecProfile {
	// CNSA 2.0: each rekey redoes the IKE profile's hybrid key exchange,
	// ECDH P-384 then ML-KEM-1024, required (RFC 9370 applies to
	// CREATE_CHILD_SA too; D333).
	cnsa2 := mkIPsec("p2-NSA-CNSA2-GCM-256", "NSA CNSA 2.0: ESP AES-256-GCM, PFS ECDH P-384 plus ML-KEM-1024 (RFC 9370 additional key exchange), as in the IKE profile. ML-KEM-1024 is necessary",
		[]string{"aes256gcm16"}, nil, "ecp384")
	cnsa2.AdditionalKE, cnsa2.PQRequired = []string{"mlkem1024"}, true
	return []IPsecProfile{
		mkIPsec("p2-NSA-CNSA1-GCM-256", "NSA CNSA 1.0, RFC 9206: ESP AES-256-GCM, PFS ECDH P-384",
			[]string{"aes256gcm16"}, nil, "ecp384"),
		mkIPsec("p2-NSA-CNSA1-CBC-256", "NSA CNSA 1.0, RFC 9206: ESP AES-256-CBC with HMAC-SHA-384, PFS ECDH P-384",
			[]string{"aes256"}, []string{"sha384"}, "ecp384"),
		cnsa2,
		mkIPsec("p2-IETF-RFC8221", "IETF RFC 8221 MUST for ESP: AES-GCM-16 and AES-CBC with HMAC-SHA2-256 (128-bit keys), PFS group 19 (the RFC does not specify a PFS group)",
			[]string{"aes128gcm16", "aes128"}, []string{"sha256"}, "ecp256"),
		mkIPsec("p2-NIST-SP800-77r1", "NIST SP 800-77 Rev. 1 recommendations: ESP AES-GCM (256, 128), PFS ECDH P-384",
			[]string{"aes256gcm16", "aes128gcm16"}, nil, "ecp384"),
		mkIPsec("p2-BSI-TR02102-3", "BSI TR-02102-3 (Germany) recommendations: ESP AES-GCM (256, 128), PFS Brainpool P-384 (group 29)",
			[]string{"aes256gcm16", "aes128gcm16"}, nil, "ecp384bp"),
	}
}

// retiredNote ends the comment of a retired built-in's copy.
const retiredNote = ". This was a built-in profile before release 1.9. The gateway does not offer it now, because NSA withdrew Suite B. CNSA replaced Suite B. Move to a CNSA profile"

// RetiredIKEProfiles and RetiredIPsecProfiles are built-in profiles that
// are no longer offered (D333): NSA withdrew Suite B. A configuration that
// names one and does not define it gets it as a profile of its own when it
// is read (MigrateProfileRefs), with the same name and settings, so that it
// gives the operating system the same as before.
func RetiredIKEProfiles() []IKEProfile {
	retired := func(name, comment string, enc, hash, dh []string) IKEProfile {
		p := mkIKE(name, comment+retiredNote, enc, hash, dh, nil, false)
		p.Builtin = false
		return p
	}
	return []IKEProfile{
		retired("p1-NSA-SuiteB-GCM-128", "NSA Suite B, RFC 6379 Suite-B-GCM-128: IKEv2 AES-128-CBC, HMAC-SHA-256 (PRF and integrity), 256-bit ECP",
			[]string{"aes128"}, []string{"sha256"}, []string{"ecp256"}),
		retired("p1-NSA-SuiteB-GCM-256", "NSA Suite B, RFC 6379 Suite-B-GCM-256: IKEv2 AES-256-CBC, HMAC-SHA-384 (PRF and integrity), 384-bit ECP",
			[]string{"aes256"}, []string{"sha384"}, []string{"ecp384"}),
	}
}

// RetiredIPsecProfiles: see RetiredIKEProfiles.
func RetiredIPsecProfiles() []IPsecProfile {
	retired := func(name, comment string, enc []string, pfs string) IPsecProfile {
		p := mkIPsec(name, comment+retiredNote, enc, nil, pfs)
		p.Builtin = false
		return p
	}
	return []IPsecProfile{
		retired("p2-NSA-SuiteB-GCM-128", "NSA Suite B, RFC 6379 Suite-B-GCM-128: ESP AES-128-GCM (16-octet ICV), PFS 256-bit ECP",
			[]string{"aes128gcm16"}, "ecp256"),
		retired("p2-NSA-SuiteB-GCM-256", "NSA Suite B, RFC 6379 Suite-B-GCM-256: ESP AES-256-GCM (16-octet ICV), PFS 384-bit ECP",
			[]string{"aes256gcm16"}, "ecp384"),
	}
}

// Built-in profile names of before and what they became: the names of
// before D34, and those named after the baseline project (D333).
// References are migrated when a configuration is read (the gateway's
// running configuration, candidate and revisions; model files), unless it
// defines a profile of that name itself. The old "suiteb-gcm-256" IKE
// profile used AES-GCM, which RFC 6379 Suite B does not (it specifies
// AES-CBC for IKE): it maps to CNSA 1.0's GCM profile. The IPSec one maps
// to Suite B's, which is retired, so it ends as the retired copy.
var (
	LegacyIKEProfiles = map[string]string{
		"default":                  "p1-Roswell-Default",
		"suiteb-gcm-256":           "p1-NSA-CNSA1-GCM-256",
		"strong-pq-ready":          "p1-Roswell-PQ-Hybrid",
		"p1-swanctl-tui-Default":   "p1-Roswell-Default",
		"p1-swanctl-tui-PQ-Hybrid": "p1-Roswell-PQ-Hybrid",
	}
	LegacyIPsecProfiles = map[string]string{
		"default":                "p2-Roswell-Default",
		"suiteb-gcm-256":         "p2-NSA-SuiteB-GCM-256",
		"p2-swanctl-tui-Default": "p2-Roswell-Default",
	}
)

// MigrateProfileRefs brings the profile references of a configuration of
// an earlier release to the built-ins of now (D34, D333). ikeOwn and
// ipsecOwn report whether the configuration defines a profile of a name
// itself; such a name is left alone. A reference to a renamed built-in
// gets the new name. A reference to a retired one returns its definition,
// once, to be added to the configuration as its own. Renaming comes first,
// so that an old name of a retired profile ends at the retired copy.
func MigrateProfileRefs(ikeOwn, ipsecOwn func(string) bool, ikeRefs, ipsecRefs []*string) (addIKE []IKEProfile, addIPsec []IPsecProfile) {
	added := map[string]bool{}
	for _, r := range ikeRefs {
		if n, ok := LegacyIKEProfiles[*r]; ok && !ikeOwn(*r) {
			*r = n
		}
		for _, p := range RetiredIKEProfiles() {
			if p.Name == *r && !ikeOwn(p.Name) && !added["ike "+p.Name] {
				addIKE, added["ike "+p.Name] = append(addIKE, p), true
			}
		}
	}
	for _, r := range ipsecRefs {
		if n, ok := LegacyIPsecProfiles[*r]; ok && !ipsecOwn(*r) {
			*r = n
		}
		for _, p := range RetiredIPsecProfiles() {
			if p.Name == *r && !ipsecOwn(p.Name) && !added["esp "+p.Name] {
				addIPsec, added["esp "+p.Name] = append(addIPsec, p), true
			}
		}
	}
	return addIKE, addIPsec
}

// The name of a built-in profile means that profile and no other (SPEC §5):
// a profile of one's own may not take it, and a commit that has one is
// refused. A configuration of an earlier release may have had a profile of
// its own under a name that a built-in took later: D333 gave three
// built-ins the names p1-Roswell-Default, p1-Roswell-PQ-Hybrid and
// p2-Roswell-Default. When it is read, such a profile is renamed and the
// references to it follow (D339), so that it gives what it gave and its
// next commit is not refused. Only these names are handled so: under any
// other built-in name no valid configuration ever had a profile of its own.
var (
	laterIKENames   = []string{"p1-Roswell-Default", "p1-Roswell-PQ-Hybrid"}
	laterIPsecNames = []string{"p2-Roswell-Default"}
)

// shadowNote ends the comment of an own profile so renamed.
const shadowNote = "The old name was %s. A built-in profile has that name now"

// RenameOwnBuiltinNames renames each profile of a configuration's own that
// bears a name a built-in profile took later to <name>-own (or -own-2 and
// so on, the first free name), with a note in its comment, and makes the
// references that named it name it so. It runs before MigrateProfileRefs,
// so that an old built-in name that leads to such a name leads to the
// built-in, as it did when the configuration was written.
func RenameOwnBuiltinNames(ike *[]IKEProfile, esp *[]IPsecProfile, ikeRefs, espRefs []*string) {
	taken := map[string]bool{}
	for _, p := range *ike {
		taken["ike "+p.Name] = true
	}
	for _, p := range *esp {
		taken["esp "+p.Name] = true
	}
	for _, p := range append(BuiltinIKEProfiles(), RetiredIKEProfiles()...) {
		taken["ike "+p.Name] = true
	}
	for _, p := range append(BuiltinIPsecProfiles(), RetiredIPsecProfiles()...) {
		taken["esp "+p.Name] = true
	}
	for n := range LegacyIKEProfiles {
		taken["ike "+n] = true
	}
	for n := range LegacyIPsecProfiles {
		taken["esp "+n] = true
	}
	free := func(kind, name string) string {
		n := name + "-own"
		for i := 2; taken[kind+" "+n]; i++ {
			n = fmt.Sprintf("%s-own-%d", name, i)
		}
		taken[kind+" "+n] = true
		return n
	}
	note := func(comment, old string) string {
		comment = strings.TrimSuffix(strings.TrimSpace(comment), ".")
		if comment != "" {
			comment += ". "
		}
		return comment + fmt.Sprintf(shadowNote, old)
	}
	follow := func(refs []*string, old, now string) {
		for _, r := range refs {
			if *r == old {
				*r = now
			}
		}
	}
	for i := range *ike {
		p := &(*ike)[i]
		if p.Builtin || !slices.Contains(laterIKENames, p.Name) {
			continue
		}
		old := p.Name
		p.Name, p.Comment = free("ike", old), note(p.Comment, old)
		follow(ikeRefs, old, p.Name)
	}
	for i := range *esp {
		p := &(*esp)[i]
		if p.Builtin || !slices.Contains(laterIPsecNames, p.Name) {
			continue
		}
		old := p.Name
		p.Name, p.Comment = free("esp", old), note(p.Comment, old)
		follow(espRefs, old, p.Name)
	}
}

// MigrateBuiltinNames renames a profile of the model's own that bears a
// name a built-in took later (D339), rewrites references to renamed built-in
// profiles, and adds a retired built-in that is named as the model's own
// (D333).
func (m *Model) MigrateBuiltinNames() {
	var ike, esp []*string
	for i := range m.Gateways {
		ike = append(ike, &m.Gateways[i].IKEProfile)
	}
	for i := range m.Tunnels {
		esp = append(esp, &m.Tunnels[i].IPsecProfile)
	}
	RenameOwnBuiltinNames(&m.IKEProfiles, &m.IPsecProfiles, ike, esp)
	addIKE, addESP := MigrateProfileRefs(func(n string) bool { return m.IKEProfile(n) != nil },
		func(n string) bool { return m.IPsecProfile(n) != nil }, ike, esp)
	m.IKEProfiles = append(m.IKEProfiles, addIKE...)
	m.IPsecProfiles = append(m.IPsecProfiles, addESP...)
}

// AddBuiltins adds every built-in profile whose name the model does not
// already define. A model file's profile of its own under a built-in's
// name keeps it and is the one found by that name (the baseline's rule for
// model files); one under a name a built-in took later is renamed when the
// file is read (MigrateBuiltinNames, D339). The gateway's configuration
// refuses such a name at a commit.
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
