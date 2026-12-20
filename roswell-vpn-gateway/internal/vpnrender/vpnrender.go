// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package vpnrender turns the VPN Connections of a configuration into
// swanctl configuration, one piece per Outside interface: every outside
// routing instance has its own charon, and a VPN Connection is written
// into the instance of its Outside interface and nowhere else (D47, D91).
//
// It is a pure function of the configuration (SPEC §2.1 rule 3). The
// swanctl text itself comes from the renderer copied from swanctl-tui:
// each VPN Connection is translated into that renderer's gateway and
// tunnels.
package vpnrender

import (
	"crypto"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/model"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/render"
)

// Header marks generated text.
const Header = "# Written by the Roswell VPN Gateway. Do not edit: it is replaced at every commit."

// ReplayWindow is the anti-replay window of the built-in profiles (D96).
const ReplayWindow = config.BuiltinReplayWindow

// Instance is the swanctl configuration of one Outside interface's charon.
type Instance struct {
	Outside     string   // label of the Ethernet interface, OUT-nn; its VLANs are included
	Connections []string // names of the enabled VPN Connections in it
	// Swanctl is the whole swanctl.conf: connections and secrets. It holds
	// pre-shared keys and is written readable by root only.
	Swanctl string
	// The credentials this instance needs, by name in the PKI. An instance
	// is given these and no others (D47).
	LocalCerts []string // with their private keys
	PeerCerts  []string // pinned peer certificates
	CAs        []string // trusted CAs, with their revocation lists
	// Unresolved are the VPN Connections left out because their peer's
	// host name has no known address yet. They are added as soon as vgwd
	// resolves the name.
	Unresolved []string
	// Starts are the VPN Connections in it that this gateway starts by
	// itself, and keeps up (D355).
	Starts []string
}

// Resolver gives the address in use for a peer host name. The renderer
// never writes a host name into a daemon's configuration (D83).
type Resolver func(host string, v4 bool) (netip.Addr, bool)

// CertKeys gives the public key of a certificate of the PKI by its name,
// nil when there is none. The renderer needs to know whether a VPN
// Connection's own certificate is ML-DSA: its peer must then sign with
// ML-DSA too (D346).
type CertKeys func(name string) crypto.PublicKey

// Render returns one Instance per Outside interface of the configuration,
// in label order, including those without any VPN Connection (their charon
// is not needed and Swanctl is empty of connections).
func Render(c *config.Config, resolve Resolver) ([]Instance, error) {
	return RenderFor(c, resolve, nil, nil)
}

// RenderFor is Render without the VPN Connections skip says to leave out:
// the Failover tunnels of a member that does not hold the cluster
// addresses (D248). keys, when not nil, gives the certificates' keys.
func RenderFor(c *config.Config, resolve Resolver, keys CertKeys, skip func(v *config.VPNConnection) bool) ([]Instance, error) {
	var out []Instance
	seen := map[string]bool{}
	for _, in := range c.Interfaces {
		// One daemon per outside routing instance: an Outside interface
		// and the VLANs on it share one.
		ref, ok := config.ParseInterface(in.Label)
		if !ok || !ref.Outside || seen[ref.Parent()] {
			continue
		}
		seen[ref.Parent()] = true
		in := config.Interface{Label: ref.Parent()}
		inst := Instance{Outside: in.Label}
		var conns, secrets []string
		for i := range c.VPNConnections {
			// Address objects are replaced by their values here, once.
			v := c.Resolved(&c.VPNConnections[i])
			if vr, ok := config.ParseInterface(v.OutsideInterface); !v.IsEnabled() || !ok || vr.Parent() != in.Label {
				continue
			}
			if skip != nil && skip(v) {
				continue
			}
			// Host names are replaced by their addresses. One that has
			// none yet is left out until it has; with none at all the
			// VPN Connection waits (D300).
			var peers []string
			local, _ := netip.ParseAddr(v.LocalAddress)
			for _, peer := range v.PeerAddresses {
				if config.IsHostName(peer) {
					a, ok := netip.Addr{}, false
					if resolve != nil {
						a, ok = resolve(peer, local.Is4())
					}
					if !ok {
						continue
					}
					peer = a.String()
				}
				if !slices.Contains(peers, peer) {
					peers = append(peers, peer)
				}
			}
			if len(peers) == 0 {
				inst.Unresolved = append(inst.Unresolved, v.Name)
				continue
			}
			f, err := one(c, v, peers, keys)
			if err != nil {
				return nil, fmt.Errorf("VPN Connection %s: %w", v.Name, err)
			}
			inst.Connections = append(inst.Connections, v.Name)
			if starts(f.Conf) {
				inst.Starts = append(inst.Starts, v.Name)
			}
			if v.Auth.Local.Method == "certificate" {
				inst.LocalCerts = add(inst.LocalCerts, v.Auth.Local.Cert)
			}
			if v.Auth.Peer.Method == "certificate" {
				inst.PeerCerts = add(inst.PeerCerts, v.Auth.Peer.Cert)
				inst.CAs = add(inst.CAs, v.Auth.Peer.CA)
			}
			conns = append(conns, body(f.Conf, "connections"))
			if f.Secrets != "" {
				secrets = append(secrets, body(f.Secrets, "secrets"))
			}
		}
		var b strings.Builder
		b.WriteString(Header + "\n")
		b.WriteString("connections {\n" + strings.Join(conns, "") + "}\n")
		b.WriteString("secrets {\n" + strings.Join(secrets, "") + "}\n")
		inst.Swanctl = b.String()
		out = append(out, inst)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Outside < out[j].Outside })
	return out, nil
}

func add(list []string, name string) []string {
	if name == "" {
		return list
	}
	for _, n := range list {
		if n == name {
			return list
		}
	}
	return append(list, name)
}

// body returns what is inside the named top-level section of a rendered
// file, so that several can share one section.
func body(text, section string) string {
	lines := strings.Split(text, "\n")
	var out []string
	in := false
	for _, ln := range lines {
		switch {
		case !in && strings.HasPrefix(ln, section+" {"):
			in = true
		case in && ln == "}":
			in = false
		case in:
			out = append(out, ln)
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// peerSignatures is what the peer of a VPN Connection must sign with
// (D346): when its own certificate is ML-DSA, ML-DSA too, of any level,
// and ML-DSA-87 under a CNSA 2.0 profile. Empty: anything, as before.
func peerSignatures(v *config.VPNConnection, ike *model.IKEProfile, keys CertKeys) string {
	if keys == nil || v.Auth.Local.Method != "certificate" || v.Auth.Peer.Method != "certificate" {
		return ""
	}
	if pki.MLDSALevel(keys(v.Auth.Local.Cert)) == 0 {
		return ""
	}
	if ike.CNSA2() {
		return model.MLDSAPeer87
	}
	return model.MLDSAPeerAny
}

// one renders a single VPN Connection through the copied renderer.
func one(c *config.Config, v *config.VPNConnection, peers []string, keys CertKeys) (render.File, error) {
	ike := c.IKE(v.IKEProfile)
	esp := c.IPsec(v.IPsecProfile)
	ti := c.Tunnel(v.TunnelInterface)
	if ike == nil || esp == nil || ti == nil {
		return render.File{}, fmt.Errorf("a profile or the Tunnel Interface is missing (the configuration was not validated)")
	}
	local, err := netip.ParseAddr(v.LocalAddress)
	if err != nil {
		return render.File{}, err
	}
	ikeP, espP := *ike, *esp
	// The built-in profiles carry the gateway's anti-replay window; a
	// profile the admin wrote keeps the value the admin chose.
	if espP.Builtin && espP.AntiReplay.Enabled && espP.AntiReplay.Window < ReplayWindow {
		espP.AntiReplay.Window = ReplayWindow
	}

	m := &model.Model{SchemaVersion: model.SchemaVersion}
	m.IKEProfiles = []model.IKEProfile{ikeP}
	m.IPsecProfiles = []model.IPsecProfile{espP}
	m.TunnelInterfaces = []model.TunnelInterface{{Name: ti.Label(), IfID: ti.ID}}
	m.Gateways = []model.Gateway{{
		Name:         v.Name,
		LocalAddress: model.LocalAddress{IP: local.String()},
		PeerAddress:  peers[0],
		OtherPeers:   peers[1:],
		IKEProfile:   ikeP.Name,
		Auth:         v.Auth,
		IDs:          model.IDs{Local: v.LocalID, Peer: v.PeerID},
		// The peer of an ML-DSA certificate signs with ML-DSA (D346).
		PeerSignatures: peerSignatures(v, &ikeP, keys),
	}}
	// The gateway's certificate is always sent (D171). strongSwan sends it
	// only when the peer asks for one, and not every peer asks: Libreswan
	// as the initiator did not, and then had nothing to check the
	// signature with.
	if v.Auth.Local.Method == "certificate" {
		m.Gateways[0].Certs.Send = model.SendAlways
	}
	// A peer reached by name is expected to identify itself by that name:
	// its address may change, which is why it has a name. An ID the admin
	// set is kept.
	if name := v.PeerAddresses.First(); len(v.PeerAddresses) == 1 && config.IsHostName(name) && v.PeerID.Value == "" {
		m.Gateways[0].IDs.Peer = model.ID{Type: "fqdn", Value: strings.TrimSuffix(name, ".")}
	}
	neg := v.Negotiation
	if neg == "" {
		neg = model.NegInitiate
	}
	for i, p := range Children(v, local.Is4(), ikeP.Version) {
		name := v.Name
		if i > 0 || ikeP.Version == 1 && len(Children(v, local.Is4(), 1)) > 1 {
			name = fmt.Sprintf("%s-%d", v.Name, i+1)
		}
		m.Tunnels = append(m.Tunnels, model.Tunnel{
			Name: name, Gateway: v.Name, IPsecProfile: espP.Name, TunnelInterface: ti.Label(),
			ProxyIDLocal: p.Local, ProxyIDRemote: p.Remote, Negotiation: neg,
		})
	}
	f, err := render.VPN(m, v.Name)
	if err != nil {
		return f, err
	}
	f.Conf = persistent(f.Conf)
	return f, nil
}

// persistent makes a VPN Connection that initiates keep trying. A gateway
// must bring its tunnel back by itself after the peer was unreachable,
// refused the first attempt, or restarted: the daemon retries without
// limit while the peer does not answer, and negotiates again as soon as
// traffic wants the tunnel.
//
// When the peer closes the tunnel, or refuses an attempt outright
// (AUTHENTICATION_FAILED, NO_PROPOSAL_CHOSEN), the daemon itself starts
// nothing: vgwd starts the tunnel again when it has none (engine.KeepUp,
// D355), after the peer had a moment to start it itself. Before D355 the
// daemon started it again at once when the peer closed it
// (close_action = start, D242), and nothing started it after a refusal;
// that start ran beside the peer's own start, and two IKE SAs stayed up.
var startLine = regexp.MustCompile(`(?m)^([ \t]*)start_action = start\n`)

func persistent(conf string) string {
	if !strings.Contains(conf, "start_action = start\n") {
		return conf
	}
	conf = startLine.ReplaceAllString(conf, "${1}start_action = trap|start\n${1}close_action = trap\n")
	return strings.Replace(conf, "        mobike = no\n", "        mobike = no\n        keyingtries = 0\n", 1)
}

// Starts reports whether a rendered connection starts by itself, so that
// vgwd keeps it up (D355).
func starts(conf string) bool { return strings.Contains(conf, "start_action = trap|start\n") }

// Pair is the Proxy IDs of one child.
type Pair struct{ Local, Remote []string }

// Children returns the Proxy IDs of each child a VPN Connection becomes.
//
// A blank list means "any" of the chosen family or families (D105). The
// family of the Local Address is listed first: a peer that carries only
// that family then narrows the proposal instead of refusing it (D114).
//
// IKEv2 carries everything in one child. IKEv1 carries one pair of
// selectors per negotiation, so each pair becomes a child of its own; the
// admin still configures one VPN Connection (D112, D113).
func Children(v *config.VPNConnection, localIs4 bool, ikeVersion int) []Pair {
	fams := []bool{} // true = IPv4
	switch v.Family() {
	case config.FamilyIPv4:
		fams = []bool{true}
	case config.FamilyIPv6:
		fams = []bool{false}
	default:
		fams = []bool{localIs4, !localIs4}
	}
	side := func(list []string, v4 bool) []string {
		var out []string
		for _, s := range list {
			if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() == v4 {
				out = append(out, p.Masked().String())
			}
		}
		if len(out) == 0 {
			if v4 {
				return []string{"0.0.0.0/0"}
			}
			return []string{"::/0"}
		}
		return out
	}
	if ikeVersion != 1 {
		var p Pair
		for _, f := range fams {
			p.Local = append(p.Local, side(v.ProxyIDLocal, f)...)
			p.Remote = append(p.Remote, side(v.ProxyIDRemote, f)...)
		}
		return []Pair{p}
	}
	var out []Pair
	for _, f := range fams {
		for _, l := range side(v.ProxyIDLocal, f) {
			for _, r := range side(v.ProxyIDRemote, f) {
				out = append(out, Pair{Local: []string{l}, Remote: []string{r}})
			}
		}
	}
	return out
}
