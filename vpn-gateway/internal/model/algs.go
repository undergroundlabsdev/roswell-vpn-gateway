// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package model

import "strings"

// Alg is one algorithm offered in the profile editors. The UI shows Label,
// the name commercial gateways use (Palo Alto Networks wording, with the
// Check Point / Fortinet / AWS names in Note); the model file and the
// generated strongSwan config use Name, strongSwan's proposal keyword
// (DECISIONS D27).
type Alg struct {
	Name  string // strongSwan keyword, stored and rendered
	Label string // shown in the UI
	Note  string // other vendors' names, key size
	Weak  bool   // red "Weak" badge; warned on, never blocked
	AEAD  bool   // combined mode (GCM): integrity is built in

	// Transform is strongSwan's name for the algorithm a plugin must
	// provide (AES_CBC, HMAC_SHA2_256_128, MODP_2048, ML_KEM_768), as
	// `swanctl --list-algs` prints it; used to check the daemon supports it.
	Transform string
}

// The offered algorithms (D27, D28): current ones commercial gateways use,
// plus newer ones strongSwan supports that products are adopting (Brainpool,
// Curve25519/448, ML-KEM). Anything deprecated by RFC 8247 / RFC 8221
// (3DES, MD5, SHA-1, MODP groups 1/2/5/22-24, small ECP groups) or not
// offered by commercial peers (ChaCha20-Poly1305, GCM-8/12, CTR, CCM, XCBC)
// is left out.
var (
	Encryptions = []Alg{
		{Name: "aes256gcm16", Label: "aes-256-gcm", Note: "AES-GCM-256 · AES256-GCM-16 (AWS) · GCMAES256 (Azure)", AEAD: true, Transform: "AES_GCM_16"},
		{Name: "aes128gcm16", Label: "aes-128-gcm", Note: "AES-GCM-128 · AES128-GCM-16 (AWS) · GCMAES128 (Azure)", AEAD: true, Transform: "AES_GCM_16"},
		{Name: "aes256", Label: "aes-256-cbc", Note: "AES-256 · AES256", Transform: "AES_CBC"},
		{Name: "aes192", Label: "aes-192-cbc", Note: "AES-192 · AES192", Transform: "AES_CBC"},
		{Name: "aes128", Label: "aes-128-cbc", Note: "AES-128 · AES128", Transform: "AES_CBC"},
	}
	// Integrities are the "Authentication" (hash) choices. With a GCM cipher
	// the hash is used as the PRF instead, as PAN-OS and FortiGate do.
	Integrities = []Alg{
		{Name: "sha512", Label: "sha512", Note: "SHA-512 · HMAC-SHA2-512", Transform: "HMAC_SHA2_512_256"},
		{Name: "sha384", Label: "sha384", Note: "SHA-384 · HMAC-SHA2-384", Transform: "HMAC_SHA2_384_192"},
		{Name: "sha256", Label: "sha256", Note: "SHA-256 · HMAC-SHA2-256", Transform: "HMAC_SHA2_256_128"},
	}
	// PRFs are kept for model files that set one explicitly; the UI derives
	// the PRF from the Authentication hash.
	PRFs = []Alg{
		{Name: "prfsha512", Label: "sha512 (PRF)", Transform: "PRF_HMAC_SHA2_512"},
		{Name: "prfsha384", Label: "sha384 (PRF)", Transform: "PRF_HMAC_SHA2_384"},
		{Name: "prfsha256", Label: "sha256 (PRF)", Transform: "PRF_HMAC_SHA2_256"},
	}
	// DHGroups are the (first) key exchange, by IKE group number. Transform
	// is strongSwan's name for it, used to check the daemon supports it.
	DHGroups = []Alg{
		{Name: "modp2048", Label: "group14", Note: "2048-bit MODP", Transform: "MODP_2048"},
		{Name: "modp3072", Label: "group15", Note: "3072-bit MODP", Transform: "MODP_3072"},
		{Name: "modp4096", Label: "group16", Note: "4096-bit MODP", Transform: "MODP_4096"},
		{Name: "modp6144", Label: "group17", Note: "6144-bit MODP (slow)", Transform: "MODP_6144"},
		{Name: "modp8192", Label: "group18", Note: "8192-bit MODP (slow)", Transform: "MODP_8192"},
		{Name: "ecp256", Label: "group19", Note: "256-bit ECP (NIST P-256)", Transform: "ECP_256"},
		{Name: "ecp384", Label: "group20", Note: "384-bit ECP (NIST P-384)", Transform: "ECP_384"},
		{Name: "ecp521", Label: "group21", Note: "521-bit ECP (NIST P-521)", Transform: "ECP_521"},
		{Name: "ecp256bp", Label: "group28", Note: "256-bit Brainpool", Transform: "ECP_256_BP"},
		{Name: "ecp384bp", Label: "group29", Note: "384-bit Brainpool", Transform: "ECP_384_BP"},
		{Name: "ecp512bp", Label: "group30", Note: "512-bit Brainpool", Transform: "ECP_512_BP"},
		{Name: "curve25519", Label: "group31", Note: "Curve25519 (X25519)", Transform: "CURVE_25519"},
		{Name: "curve448", Label: "group32", Note: "Curve448 (X448)", Transform: "CURVE_448"},
	}
	// PQKEMs are post-quantum key exchanges, negotiated in addition to the
	// DH group (RFC 9370 "additional key exchange"; PAN-OS 11.1+ and others).
	PQKEMs = []Alg{
		{Name: "mlkem512", Label: "ml-kem-512", Note: "IKE group 35, post-quantum", Transform: "ML_KEM_512"},
		{Name: "mlkem768", Label: "ml-kem-768", Note: "IKE group 36, post-quantum (recommended)", Transform: "ML_KEM_768"},
		{Name: "mlkem1024", Label: "ml-kem-1024", Note: "IKE group 37, post-quantum", Transform: "ML_KEM_1024"},
	}
)

// FindAlg looks a keyword up in a catalog.
func FindAlg(cat []Alg, name string) (Alg, bool) {
	for _, a := range cat {
		if a.Name == name {
			return a, true
		}
	}
	return Alg{}, false
}

// IsAEAD reports whether an encryption keyword is a combined-mode cipher.
func IsAEAD(name string) bool {
	a, ok := FindAlg(Encryptions, name)
	return ok && a.AEAD
}

// Label is the UI name for a strongSwan keyword (the keyword itself when it
// is not in a catalog, e.g. something a peer negotiated).
func Label(keyword string) string {
	for _, cat := range [][]Alg{Encryptions, Integrities, PRFs, DHGroups, PQKEMs} {
		if a, ok := FindAlg(cat, keyword); ok {
			return a.Label
		}
	}
	return keyword
}

// DisplayProposal turns a strongSwan proposal ("aes256-sha256-ecp256", or
// several separated by commas) into UI names ("aes-256-cbc / sha256 / group19").
// Additional key exchanges show as "+ ml-kem-768" ("(optional)" with keX_none).
func DisplayProposal(p string) string {
	var props []string
	for _, prop := range strings.Split(p, ",") {
		var parts, extra []string
		optional := false
		for _, k := range strings.Split(prop, "-") {
			if k == "" {
				continue
			}
			if base, ok := additional(k); ok {
				if base == "none" {
					optional = true
				} else {
					extra = append(extra, Label(base))
				}
				continue
			}
			parts = append(parts, Label(k))
		}
		s := strings.Join(parts, " / ")
		if len(extra) > 0 {
			s += " + " + strings.Join(extra, ",")
			if optional {
				s += " (optional)"
			}
		}
		props = append(props, s)
	}
	return strings.Join(props, "  |  ")
}

// additional strips a "keN_" prefix (an additional key exchange).
func additional(k string) (string, bool) {
	if len(k) > 4 && k[0:2] == "ke" && k[2] >= '1' && k[2] <= '7' && k[3] == '_' {
		return k[4:], true
	}
	return "", false
}

// TransformOf is strongSwan's algorithm name for a proposal keyword ("" for
// one the tool does not offer).
func TransformOf(keyword string) string {
	for _, cat := range [][]Alg{Encryptions, Integrities, PRFs, DHGroups, PQKEMs} {
		if a, ok := FindAlg(cat, keyword); ok {
			return a.Transform
		}
	}
	return ""
}

// SuiteBHash is the hash Suite B (RFC 6379) pairs with a GCM cipher:
// aes-128-gcm → sha256, aes-256-gcm → sha384 ("" for anything else). Some
// gateways (Check Point R82, lab-verified) use exactly that as the IKE PRF
// whatever hash they are configured with, so it is always offered (D33).
func SuiteBHash(enc string) string {
	switch enc {
	case "aes128gcm16":
		return "sha256"
	case "aes256gcm16":
		return "sha384"
	}
	return ""
}

// AutoHashes are the Suite B hashes of the GCM ciphers in a list, in order.
func AutoHashes(enc []string) []string {
	var out []string
	for _, e := range enc {
		if h := SuiteBHash(e); h != "" && !contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// PRFFor is the PRF keyword that goes with an Authentication hash.
func PRFFor(hash string) string { return "prf" + hash }
