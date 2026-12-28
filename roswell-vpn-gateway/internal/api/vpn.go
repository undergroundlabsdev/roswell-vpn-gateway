// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"sort"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/model"
)

// VPNConn is a VPN Connection as the API carries it (SPEC §5, D91). The
// pre-shared key is write-only: it is always the placeholder on the way out.
type VPNConn struct {
	Name             string `json:"name"`
	Enabled          bool   `json:"enabled"`
	Comment          string `json:"comment"`
	OutsideInterface string `json:"outside_interface"`
	LocalAddress     string `json:"local_address"`
	LocalIDType      string `json:"local_id_type"`
	LocalID          string `json:"local_id"`
	// PeerAddress is the peer's addresses in order (D300): a string when
	// it has one, as before the list, and an array when it has several.
	PeerAddress config.PeerAddrs `json:"peer_address"`
	PeerIDType  string           `json:"peer_id_type"`
	PeerID      string           `json:"peer_id"`
	LocalAuth   string           `json:"local_auth"` // psk | certificate
	LocalCert   string           `json:"local_cert"`
	PeerAuth    string           `json:"peer_auth"`
	PeerCA      string           `json:"peer_ca"`
	PeerCert    string           `json:"peer_cert"`
	PSK         string           `json:"psk"`
	// PeerPSK is the key the peer sends, when it has one of its own
	// (D301); PSK is then the key this gateway sends. Write-only, as PSK.
	// Left out of a request it stays as it is, so that a client of before
	// it cannot drop it unseen; "" removes it.
	PeerPSK         *string  `json:"peer_psk,omitempty"`
	IKEProfile      string   `json:"ike_profile"`
	IPsecProfile    string   `json:"ipsec_profile"`
	TunnelInterface string   `json:"tunnel_interface"`
	ProxyIDFamily   string   `json:"proxy_id_family"`
	ProxyIDLocal    []string `json:"proxy_id_local"`
	ProxyIDRemote   []string `json:"proxy_id_remote"`
	Tags            []string `json:"tags"`
	// NAT rules on this VPN's Tunnel Interface (D164).
	NAT         []NAT  `json:"nat"`
	Negotiation string `json:"negotiation"`
	// Monitored: alerts when it goes down and up (D375). Left out of a
	// request it stays as it is, so that a client of before it cannot drop
	// it unseen.
	Monitored *bool `json:"monitored,omitempty"`
}

func fromConfig(v *config.VPNConnection) VPNConn {
	neg := v.Negotiation
	if neg == "" {
		neg = model.NegInitiate
	}
	out := VPNConn{
		Name: v.Name, Enabled: v.IsEnabled(), Comment: v.Comment,
		OutsideInterface: v.OutsideInterface, LocalAddress: v.LocalAddress,
		LocalIDType: v.LocalID.Type, LocalID: v.LocalID.Value,
		PeerAddress: v.PeerAddresses, PeerIDType: v.PeerID.Type, PeerID: v.PeerID.Value,
		LocalAuth: v.Auth.Local.Method, LocalCert: v.Auth.Local.Cert,
		PeerAuth: v.Auth.Peer.Method, PeerCA: v.Auth.Peer.CA, PeerCert: v.Auth.Peer.Cert,
		IKEProfile: v.IKEProfile, IPsecProfile: v.IPsecProfile, TunnelInterface: v.TunnelInterface,
		ProxyIDFamily: v.Family(), ProxyIDLocal: v.ProxyIDLocal, ProxyIDRemote: v.ProxyIDRemote, Negotiation: neg,
		Monitored: new(bool),
	}
	*out.Monitored = v.Monitored
	if v.Auth.PSK != "" {
		out.PSK = config.Redacted
	}
	peer := ""
	if v.Auth.PeerPSK != "" {
		peer = config.Redacted
	}
	out.PeerPSK = &peer
	if out.ProxyIDLocal == nil {
		out.ProxyIDLocal = []string{}
	}
	if out.ProxyIDRemote == nil {
		out.ProxyIDRemote = []string{}
	}
	out.Tags = list(v.Tags)
	out.NAT = []NAT{}
	for _, n := range v.NAT {
		out.NAT = append(out.NAT, NAT{n.Name, n.Type, v.TunnelInterface, n.NATSide(), n.Real, n.SeenAs, n.Comment, v.Name})
	}
	return out
}

func (c VPNConn) toConfig() config.VPNConnection {
	v := config.VPNConnection{
		Name: c.Name, Comment: c.Comment,
		OutsideInterface: c.OutsideInterface, LocalAddress: c.LocalAddress,
		LocalID:       model.ID{Type: c.LocalIDType, Value: c.LocalID},
		PeerAddresses: c.PeerAddress, PeerID: model.ID{Type: c.PeerIDType, Value: c.PeerID},
		IKEProfile: c.IKEProfile, IPsecProfile: c.IPsecProfile, TunnelInterface: c.TunnelInterface,
		ProxyIDFamily: c.ProxyIDFamily, ProxyIDLocal: c.ProxyIDLocal, ProxyIDRemote: c.ProxyIDRemote,
		Negotiation: c.Negotiation, Tags: c.Tags,
	}
	if c.Monitored != nil {
		v.Monitored = *c.Monitored
	}
	for _, r := range c.NAT {
		side := r.Side
		if side == config.NATLocal {
			side = "" // the default is not written out
		}
		v.NAT = append(v.NAT, config.NATRule{Name: r.Name, Type: r.Type, Side: side, Real: r.Real, SeenAs: r.SeenAs, Comment: r.Comment})
	}
	v.Auth.Local = model.AuthSide{Method: c.LocalAuth, Cert: c.LocalCert}
	v.Auth.Peer = model.AuthSide{Method: c.PeerAuth, CA: c.PeerCA, Cert: c.PeerCert}
	v.Auth.PSK = c.PSK
	if c.PeerPSK != nil {
		v.Auth.PeerPSK = *c.PeerPSK
	}
	if !c.Enabled {
		v.Enabled = new(bool)
	}
	// Values that only repeat a default are not written.
	if v.ProxyIDFamily == config.FamilyIPv4 {
		v.ProxyIDFamily = ""
	}
	if v.Negotiation == model.NegInitiate {
		v.Negotiation = ""
	}
	if v.LocalID.Value == "" {
		v.LocalID = model.ID{}
	}
	if v.PeerID.Value == "" {
		v.PeerID = model.ID{}
	}
	return v
}

// store sends a changed candidate to vgwd and answers with its problems.
// store makes c the candidate and answers with what is wrong with it. It is
// refused when the candidate is not the one c was read from, or somebody
// else changed it since the page was made that the change comes from (D363).
func (s *Server) store(w http.ResponseWriter, r *http.Request, sess *session, c *config.Config) {
	text, err := c.Marshal()
	if err != nil {
		fail(w, http.StatusInternalServerError, "error", err.Error())
		return
	}
	if err := config.Fits(text); err != nil {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": []string{err.Error()}})
		return
	}
	resp := s.ask(w, control.Request{Op: control.OpLoad, Text: string(text), By: sess.name, Role: sess.role, Base: c.Base, Seen: seen(r), Typed: c.Typed})
	if resp == nil {
		return
	}
	reply(w, http.StatusOK, map[string]any{"saved": true, "problems": list(append(c.Lost, resp.Problems...)), "pending": resp.Pending, "revision": resp.CandidateRevision})
}

// seen is the revision of the candidate that a change was made from, as
// the client says with If-Match: "12"; 0 when it says none.
func seen(r *http.Request) int {
	n, err := strconv.Atoi(strings.Trim(r.Header.Get("If-Match"), `" `))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// typed reports whether one of the secrets of a change was typed: it is not
// empty, and not the placeholder of one that is kept.
func typed(secrets ...string) bool {
	for _, s := range secrets {
		if s != "" && s != config.Redacted {
			return true
		}
	}
	return false
}

// vpnGet returns the VPN Connections of the candidate and everything a
// form needs to offer: the Outside interfaces with their addresses, the
// Tunnel Interfaces and who uses each, the profiles and Virtual Routers.
func (s *Server) vpnGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	type outside struct {
		Label     string   `json:"label"`
		Addresses []string `json:"addresses"`
		// ClusterAddresses: a tunnel on one of these is a Failover tunnel (D248).
		ClusterAddresses []string `json:"cluster_addresses"`
	}
	type tunnel struct {
		Label         string   `json:"label"`
		ID            uint32   `json:"id"`
		VirtualRouter string   `json:"virtual_router"`
		Addresses     []string `json:"addresses"`
		MTU           int      `json:"mtu"` // 0: the default
		Comment       string   `json:"comment"`
		Tags          []string `json:"tags"`
		UsedBy        string   `json:"used_by"`
	}
	conns := []VPNConn{}
	for i := range c.VPNConnections {
		conns = append(conns, fromConfig(&c.VPNConnections[i]))
	}
	outs := []outside{}
	for _, in := range c.Interfaces {
		if ref, ok := config.ParseInterface(in.Label); ok && ref.Outside {
			o := outside{Label: in.Label, Addresses: []string{}}
			for _, a := range in.Addresses {
				// The Local Address is the address without its prefix length.
				for i := 0; i < len(a); i++ {
					if a[i] == '/' {
						a = a[:i]
						break
					}
				}
				o.Addresses = append(o.Addresses, a)
			}
			o.ClusterAddresses = []string{}
			for _, p := range c.ClusterAddressesOf(in.Label) {
				o.ClusterAddresses = append(o.ClusterAddresses, p.Addr().String())
			}
			outs = append(outs, o)
		}
	}
	tuns := []tunnel{}
	for _, t := range c.TunnelInterfaces {
		tn := tunnel{Label: t.Label(), ID: t.ID, VirtualRouter: t.VirtualRouter, Addresses: t.Addresses, MTU: t.MTU, Comment: t.Comment, Tags: list(t.Tags)}
		if tn.Addresses == nil {
			tn.Addresses = []string{}
		}
		// Any VPN Connection that names it, enabled or not, has taken it.
		for i := range c.VPNConnections {
			if c.VPNConnections[i].TunnelInterface == tn.Label {
				tn.UsedBy = c.VPNConnections[i].Name
			}
		}
		tuns = append(tuns, tn)
	}
	names := func(own []string, builtin []string) []string {
		seen := map[string]bool{}
		out := []string{}
		for _, n := range append(own, builtin...) {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
		return out
	}
	var ikeOwn, ikeBuilt, espOwn, espBuilt, vrs []string
	for _, p := range c.IKEProfiles {
		ikeOwn = append(ikeOwn, p.Name)
	}
	for _, p := range model.BuiltinIKEProfiles() {
		ikeBuilt = append(ikeBuilt, p.Name)
	}
	for _, p := range c.IPsecProfiles {
		espOwn = append(espOwn, p.Name)
	}
	for _, p := range model.BuiltinIPsecProfiles() {
		espBuilt = append(espBuilt, p.Name)
	}
	for _, v := range c.VirtualRouters {
		vrs = append(vrs, v.Name)
	}
	sort.Strings(vrs)
	// The names a VPN Connection may refer to in the PKI. A PKI that
	// cannot be read leaves the lists empty; the names can still be typed.
	certs, peers, cas := []string{}, []string{}, []string{}
	if resp, err := s.Backend(control.Request{Op: control.OpPKI, Sub: control.PKIList}); err == nil {
		for _, it := range resp.PKI {
			switch it.Kind {
			case control.PKIKindCert:
				certs = append(certs, it.Name)
			case control.PKIKindPeer:
				peers = append(peers, it.Name)
			case control.PKIKindTrusted:
				cas = append(cas, it.Name)
			}
		}
	}
	addrs, tags := objectsOf(c)
	reply(w, http.StatusOK, map[string]any{
		"addresses": addrs, "tags": tags,
		"certificates": certs, "peer_certificates": peers, "trusted_cas": cas,
		"connections": conns, "outside": outs, "tunnel_interfaces": tuns,
		"ike_profiles": names(ikeOwn, ikeBuilt), "ipsec_profiles": names(espOwn, espBuilt),
		"virtual_routers": vrs, "pending": pending,
	})
}

// vpnPut adds a VPN Connection to the candidate or replaces the one of
// that name. The candidate is saved even when it then has problems, so
// that the admin can go on to correct them; it cannot be committed so.
func (s *Server) vpnPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in VPNConn
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	v := in.toConfig()
	c.Typed = typed(v.Auth.PSK, v.Auth.PeerPSK)
	if same := (&config.Config{VPNConnections: []config.VPNConnection{v}}).SameTypedSecrets(); len(same) > 0 {
		reply(w, http.StatusOK, map[string]any{"saved": false, "problems": same})
		return
	}
	// No word about Monitored: it stays as it is (D375).
	if in.Monitored == nil {
		for i := range c.VPNConnections {
			if c.VPNConnections[i].Name == v.Name {
				v.Monitored = c.VPNConnections[i].Monitored
			}
		}
	}
	// No word about the peer's key: it stays as it is (D301).
	if in.PeerPSK == nil {
		for i := range c.VPNConnections {
			if c.VPNConnections[i].Name == v.Name {
				if c.VPNConnections[i].Auth.PeerPSK != "" {
					v.Auth.PeerPSK = config.Redacted // and kept as one is
				}
			}
		}
	}
	// A key left as the placeholder keeps its present value, for the peer
	// addresses and the identities it was entered for (D363).
	if v.Auth.PSK == config.Redacted || v.Auth.PeerPSK == config.Redacted {
		one := &config.Config{VPNConnections: []config.VPNConnection{v}, Addresses: c.Addresses}
		run, _, ok := s.load(w, sess, "running")
		if !ok {
			return
		}
		if missing := one.RestoreSecrets(c, run); len(missing) > 0 {
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": missing})
			return
		}
		v = one.VPNConnections[0]
	} else if v.Auth.Local.Method == "psk" && v.Auth.PSK == "" && v.Auth.PeerPSK == "" {
		// The candidate has no key, so the page asks for none to be kept: the
		// one that runs, if it fits again (D365).
		one := &config.Config{VPNConnections: []config.VPNConnection{v}, Addresses: c.Addresses}
		run, _, ok := s.load(w, sess, "running")
		if !ok {
			return
		}
		one.ReturnKeys(run)
		v = one.VPNConnections[0]
	}
	replaced := false
	for i := range c.VPNConnections {
		if c.VPNConnections[i].Name == v.Name {
			c.VPNConnections[i], replaced = v, true
		}
	}
	if !replaced {
		c.VPNConnections = append(c.VPNConnections, v)
	}
	s.store(w, r, sess, c)
}

func (s *Server) vpnDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.VPNConnections[:0]
	for _, v := range c.VPNConnections {
		if v.Name != name {
			kept = append(kept, v)
		}
	}
	if len(kept) == len(c.VPNConnections) {
		fail(w, http.StatusNotFound, "not_found", "there is no VPN Connection with that name")
		return
	}
	c.VPNConnections = kept
	s.store(w, r, sess, c)
}

// tunnelPut adds a Tunnel Interface to the candidate or replaces it.
func (s *Server) tunnelPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the tunnel ID must be a number")
		return
	}
	var in struct {
		VirtualRouter string   `json:"virtual_router"`
		Addresses     []string `json:"addresses"`
		Comment       string   `json:"comment"`
		Tags          []string `json:"tags"` // sent: they replace; left out: those there stay
		// MTU (D389): sent, it replaces, and 0 is the default; left out, as
		// by the form of a VPN Connection, what is set stays.
		MTU *int `json:"mtu"`
	}
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	t := config.TunnelInterface{ID: uint32(id), VirtualRouter: in.VirtualRouter, Addresses: in.Addresses, Comment: in.Comment, Tags: in.Tags}
	if in.MTU != nil {
		t.MTU = *in.MTU
	}
	replaced := false
	for i := range c.TunnelInterfaces {
		if c.TunnelInterfaces[i].ID == t.ID {
			if in.Tags == nil {
				t.Tags = c.TunnelInterfaces[i].Tags
			}
			if in.MTU == nil {
				t.MTU = c.TunnelInterfaces[i].MTU
			}
			c.TunnelInterfaces[i], replaced = t, true
		}
	}
	if !replaced {
		c.TunnelInterfaces = append(c.TunnelInterfaces, t)
	}
	s.store(w, r, sess, c)
}

func (s *Server) tunnelDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the tunnel ID must be a number")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	kept := c.TunnelInterfaces[:0]
	for _, t := range c.TunnelInterfaces {
		if t.ID != uint32(id) {
			kept = append(kept, t)
		}
	}
	if len(kept) == len(c.TunnelInterfaces) {
		fail(w, http.StatusNotFound, "not_found", "there is no Tunnel Interface with that ID")
		return
	}
	c.TunnelInterfaces = kept
	s.store(w, r, sess, c)
}
