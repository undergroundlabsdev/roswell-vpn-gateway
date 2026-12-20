// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package render writes one IKE Gateway of package model and its tunnels
// as swanctl configuration. It is pure: no I/O. Package vpnrender is its
// only user: it builds the model of one VPN Connection and calls VPN
// (D296). strongSwan's words connection and child exist here only as
// swanctl keywords.
package render

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"roswell-vpn-gateway/internal/model"
)

// Header marks a file as generated; files without it are never touched.
const Header = model.ManagedHeader

// ErrNoConfig means the gateway generates no file (disabled, or no enabled tunnels).
var ErrNoConfig = errors.New("generates no config")

// File is the generated config for one VPN (one IKE Gateway and its tunnels).
type File struct {
	VPN  string
	Base string // file name without extension, [a-z0-9_-]
	Conf string // conf.d/<base>.conf (0644)

	Secrets string // conf.d/<base>.secrets.conf (0600); "" if none
}

// VPN renders one gateway and its enabled tunnels.
func VPN(m *model.Model, gateway string) (File, error) {
	g := m.Gateway(gateway)
	if g == nil {
		return File{}, fmt.Errorf("no IKE Gateway named %q", gateway)
	}
	if !g.IsEnabled() {
		return File{}, fmt.Errorf("gateway is disabled: %w", ErrNoConfig)
	}
	var tunnels []*model.Tunnel
	for _, t := range m.TunnelsOf(g.Name) {
		if t.IsEnabled() {
			tunnels = append(tunnels, t)
		}
	}
	if len(tunnels) == 0 {
		return File{}, fmt.Errorf("no enabled IPSec Tunnels: %w", ErrNoConfig)
	}
	p := m.IKEProfile(g.IKEProfile)
	if p == nil {
		return File{}, fmt.Errorf("IKE Crypto Profile %q does not exist", g.IKEProfile)
	}
	peer, _, err := m.ResolvePeer(g.PeerAddress)
	if err != nil {
		return File{}, err
	}
	// charon starts the negotiation with the first of remote_addrs and
	// takes it from any of them (D300).
	addrs := peer
	for _, o := range g.OtherPeers {
		a, _, err := m.ResolvePeer(o)
		if err != nil {
			return File{}, err
		}
		addrs += ", " + a
	}

	w := newWriter()
	w.line(Header)
	w.open("connections")
	w.open(g.Name)
	w.kv("version", fmt.Sprint(p.Version))
	w.kv("local_addrs", g.LocalAddress.IP)
	w.kv("remote_addrs", addrs)
	if g.LocalPort != 0 {
		w.kv("local_port", fmt.Sprint(g.LocalPort))
	}
	if g.RemotePort != 0 {
		w.kv("remote_port", fmt.Sprint(g.RemotePort))
	}
	w.kv("proposals", ikeProposal(p))
	if p.ForceEncap {
		w.kv("encap", "yes")
	}
	w.kv("mobike", "no")
	w.kv("fragmentation", yesNo(p.Fragmentation))
	if p.Version == 1 && p.Aggressive {
		w.kv("aggressive", "yes")
	}
	if p.DPD.Enabled {
		w.kv("dpd_delay", p.DPD.Interval.String())
		if p.Version == 1 && p.DPD.Timeout > 0 {
			w.kv("dpd_timeout", p.DPD.Timeout.String())
		}
	}
	if p.Version == 1 {
		// IKEv1 has no rekeying; it reauthenticates instead.
		w.kv("reauth_time", p.Lifetime.String())
	} else {
		w.kv("rekey_time", p.Lifetime.String())
		if p.Reauth > 0 {
			w.kv("reauth_time", p.Reauth.String())
		}
	}

	if g.Auth.Local.Method == "certificate" || g.Auth.Peer.Method == "certificate" {
		if c := g.Certs.Send; c != "" && c != model.SendIfAsked {
			w.kv("send_cert", c)
		}
		if !g.Certs.RequestsPeer() {
			w.kv("send_certreq", "no")
		}
	}

	localID := idString(g.IDs.Local, g.LocalAddress.IP)
	peerID := idString(g.IDs.Peer, peer)
	w.open("local")
	w.kv("auth", authKeyword(g.Auth.Local.Method))
	if g.Auth.Local.Method == "certificate" {
		w.kv("certs", g.Auth.Local.Cert+".pem")
	}
	if localID != "" {
		w.kv("id", localID)
	}
	w.close()
	w.open("remote")
	if g.Auth.Peer.Method == "certificate" && g.PeerSignatures != "" {
		// What the peer's chain and IKE signature must be (D346).
		w.kv("auth", g.PeerSignatures)
	} else {
		w.kv("auth", authKeyword(g.Auth.Peer.Method))
	}
	if g.Auth.Peer.Method == "certificate" {
		if g.Auth.Peer.CA != "" {
			w.kv("cacerts", g.Auth.Peer.CA+".pem")
		}
		if g.Auth.Peer.Cert != "" {
			w.kv("certs", g.Auth.Peer.Cert+".pem")
		}
	}
	if peerID != "" {
		w.kv("id", peerID)
	}
	w.close()

	w.open("children")
	for _, t := range tunnels {
		if err := renderTunnel(w, m, g, p, t); err != nil {
			return File{}, fmt.Errorf("IPSec Tunnel %s: %w", t.Name, err)
		}
	}
	w.close() // children
	w.close() // gateway
	w.close() // connections

	if w.err != nil {
		return File{}, w.err
	}
	f := File{VPN: g.Name, Base: model.FileBase(g.Name), Conf: w.String()}
	if g.Auth.PSK != "" && (g.Auth.Local.Method == "psk" || g.Auth.Peer.Method == "psk") {
		if f.Secrets, err = secrets(g, localID, peerID); err != nil {
			return File{}, err
		}
	}
	return f, nil
}

func renderTunnel(w *writer, m *model.Model, g *model.Gateway, ike *model.IKEProfile, t *model.Tunnel) error {
	p := m.IPsecProfile(t.IPsecProfile)
	if p == nil {
		return fmt.Errorf("IPSec Crypto Profile %q does not exist", t.IPsecProfile)
	}
	ti := m.TunnelInterface(t.TunnelInterface)
	if ti == nil {
		return fmt.Errorf("Tunnel Interface %q does not exist", t.TunnelInterface)
	}
	local, err := proxyIDs(m, g, t.ProxyIDLocal)
	if err != nil {
		return err
	}
	remote, err := proxyIDs(m, g, t.ProxyIDRemote)
	if err != nil {
		return err
	}

	w.open(t.Name)
	w.kv("mode", "tunnel")
	w.kv("esp_proposals", ipsecProposal(p))
	w.kv("local_ts", local)
	w.kv("remote_ts", remote)
	w.kv("if_id_in", fmt.Sprint(ti.IfID))
	w.kv("if_id_out", fmt.Sprint(ti.IfID))
	w.kv("rekey_time", p.Lifetime.String())
	window := 0
	if p.AntiReplay.Enabled {
		window = p.AntiReplay.Window
	}
	w.kv("replay_window", fmt.Sprint(window))
	w.kv("copy_df", yesNo(p.CopyDF))
	w.kv("copy_ecn", yesNo(p.CopyTOS))
	dscp := p.DSCP
	if dscp == "" {
		dscp = "no"
		if p.CopyTOS {
			dscp = "out"
		}
	}
	w.kv("copy_dscp", dscp)
	if ike.DPD.Enabled {
		w.kv("dpd_action", dpdAction(ike.DPD.Action))
	}
	w.kv("start_action", startAction(t.Negotiation))
	w.close()
	return nil
}

// proxyIDs renders one side's traffic selectors; an empty side is written
// explicitly as the "any" default (SPEC §5).
func proxyIDs(m *model.Model, g *model.Gateway, entries []string) (string, error) {
	if len(entries) == 0 {
		return strings.Join(model.DefaultProxyID(g.AddressFamily), ","), nil
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		ts, err := m.ResolveProxy(e)
		if err != nil {
			return "", err
		}
		out = append(out, ts)
	}
	return strings.Join(out, ","), nil
}

// ikeProposal builds the IKE proposals. GCM ciphers and CBC ciphers go in
// separate proposals (strongSwan cannot mix them in one): GCM takes the
// Authentication hashes as PRFs, CBC takes them as integrity algorithms
// (and strongSwan derives the PRF).
func ikeProposal(p *model.IKEProfile) string {
	aead, plain := splitEnc(p.Encryption)
	var props []string
	if len(aead) > 0 {
		prf := append([]string(nil), p.PRF...)
		if len(prf) == 0 {
			for _, h := range p.Integrity {
				prf = append(prf, model.PRFFor(h))
			}
		}
		// The Suite B hash of each GCM cipher is always offered too (D33).
		for _, h := range model.AutoHashes(aead) {
			if !contains(prf, model.PRFFor(h)) {
				prf = append(prf, model.PRFFor(h))
			}
		}
		props = append(props, join(aead, prf, p.DH, additionalKE(p.AdditionalKE, p.PQRequired)))
	}
	if len(plain) > 0 {
		props = append(props, join(plain, p.Integrity, p.PRF, p.DH, additionalKE(p.AdditionalKE, p.PQRequired)))
	}
	return strings.Join(props, ",")
}

// additionalKE is the post-quantum key exchange (RFC 9370) as ke1_ entries;
// ke1_none lets peers without it still connect, unless it is required.
func additionalKE(methods []string, required bool) []string {
	var out []string
	for _, k := range methods {
		out = append(out, "ke1_"+k)
	}
	if len(out) > 0 && !required {
		out = append(out, "ke1_none")
	}
	return out
}

// ipsecProposal builds the ESP proposals; GCM needs no integrity. The
// post-quantum key exchange of a rekey follows the PFS group, as in the
// IKE proposal (D333); without a PFS group there is none (validation
// refuses that profile).
func ipsecProposal(p *model.IPsecProfile) string {
	var pfs []string
	if p.PFSDH != "" {
		pfs = append([]string{p.PFSDH}, additionalKE(p.AdditionalKE, p.PQRequired)...)
	}
	aead, plain := splitEnc(p.Encryption)
	var props []string
	if len(aead) > 0 {
		props = append(props, join(aead, pfs))
	}
	if len(plain) > 0 {
		props = append(props, join(plain, p.Integrity, pfs))
	}
	return strings.Join(props, ",")
}

func splitEnc(enc []string) (aead, plain []string) {
	for _, e := range enc {
		if model.IsAEAD(e) {
			aead = append(aead, e)
		} else {
			plain = append(plain, e)
		}
	}
	return
}

func join(lists ...[]string) string {
	var parts []string
	for _, l := range lists {
		parts = append(parts, l...)
	}
	return strings.Join(parts, "-")
}

// idString renders an identity; with no explicit ID it falls back to the
// address (SPEC §4: default = local/peer IP), or nothing for %any.
func idString(id model.ID, fallback string) string {
	if id.Type == "dn" && id.Value == "" {
		// Local: strongSwan uses the certificate's subject DN. Peer: any
		// identity the (pinned) certificate holds.
		return ""
	}
	if id.Value == "" {
		if fallback == "%any" {
			return ""
		}
		return fallback
	}
	if id.Type == "dn" {
		return `"` + id.Value + `"` // DNs contain commas
	}
	if id.Type == "keyid" {
		return "keyid:" + id.Value
	}
	return id.Value
}

func authKeyword(method string) string {
	if method == "certificate" {
		return "pubkey"
	}
	return "psk"
}

func dpdAction(a string) string {
	if a == "hold" {
		return "trap"
	}
	return a
}

func startAction(neg string) string {
	switch neg {
	case model.NegOnDemand:
		return "trap"
	case model.NegWait:
		return "none"
	}
	return "start"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// secrets renders the 0600 secrets file. Keys made only of printable ASCII
// without quotes or backslashes are written quoted; anything else as base64
// (strongSwan's 0s prefix) so no escaping is ever needed.
func secrets(g *model.Gateway, localID, peerID string) (string, error) {
	w := newWriter()
	w.line(Header)
	w.open("secrets")
	w.open("ike-" + g.Name)
	if localID != "" {
		w.kv("id-local", localID)
	}
	if peerID != "" {
		w.kv("id-peer", peerID)
	}
	w.kv("secret", secretValue(g.Auth.PSK))
	w.close()
	// A key for each direction (D301). charon sends the key that matches
	// the peer's ID best, both IDs before one, so this gateway's key above
	// is the one it sends; to check the peer it tries every key that
	// matches either ID, and this one is owned by the peer's ID alone so
	// that it is tried for this peer only. The section's name cannot be
	// that of another VPN Connection's key ("ike-" + a name).
	if g.Auth.PeerPSK != "" {
		if peerID == "" || peerID == "%any" {
			// Owned by no one, or by anyone, the key would be tried for
			// every peer.
			return "", fmt.Errorf("VPN Connection %s: a key for the peer needs the peer's ID", g.Name)
		}
		w.open("ikepeer-" + g.Name)
		w.kv("id-peer", peerID)
		w.kv("secret", secretValue(g.Auth.PeerPSK))
		w.close()
	}
	w.close()
	if w.err != nil {
		return "", w.err
	}
	return w.String(), nil
}

// secretValue writes a key quoted, or as base64 when it holds anything
// that would need escaping.
func secretValue(k string) string {
	if !plainSecret(k) {
		return "0s" + base64.StdEncoding.EncodeToString([]byte(k))
	}
	return `"` + k + `"`
}

func plainSecret(s string) bool {
	for _, r := range s {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

// ---- writer ---------------------------------------------------------------------

type writer struct {
	lines []string
	depth int
	// err is the first value that could not be written safely (D293).
	// Validation refuses such a value first; this is the last line of
	// defence, so that no field can add a section or a setting to the file.
	err error
}

// safeValue reports whether v can be written as a value of swanctl.conf
// and mean only itself: one quoted string with no quote or backslash in
// it, or a bare value with no character the parser gives a meaning to.
func safeValue(v string) bool {
	if strings.TrimSpace(v) == "" {
		return false
	}
	inner, quoted := v, len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"'
	if quoted {
		inner = v[1 : len(v)-1]
	}
	for _, r := range inner {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return false
		}
		if !quoted && strings.ContainsRune("{}#", r) {
			return false
		}
	}
	return true
}

// safeName reports whether a section or key name is one word of letters,
// digits and . _ - (D293).
func safeName(n string) bool {
	if n == "" {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-", r)) {
			return false
		}
	}
	return true
}

func newWriter() *writer { return &writer{} }

func (w *writer) line(s string) {
	w.lines = append(w.lines, strings.Repeat("    ", w.depth)+s)
}

func (w *writer) kv(k, v string) {
	if w.err == nil && (!safeName(k) || !safeValue(v)) {
		w.err = fmt.Errorf("%s: %q cannot be written into strongSwan's configuration", k, v)
	}
	w.line(k + " = " + v)
}

func (w *writer) open(name string) {
	if w.err == nil && !safeName(name) {
		w.err = fmt.Errorf("%q cannot be the name of a section of strongSwan's configuration", name)
	}
	w.line(name + " {")
	w.depth++
}

func (w *writer) close() {
	w.depth--
	w.line("}")
}

func (w *writer) String() string { return strings.Join(w.lines, "\n") + "\n" }

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
