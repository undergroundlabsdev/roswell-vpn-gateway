// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// vpnConn mirrors the API's VPN Connection.
type vpnConn struct {
	Name             string   `json:"name"`
	Enabled          bool     `json:"enabled"`
	Comment          string   `json:"comment"`
	OutsideInterface string   `json:"outside_interface"`
	LocalAddress     string   `json:"local_address"`
	LocalIDType      string   `json:"local_id_type"`
	LocalID          string   `json:"local_id"`
	PeerAddresses    peerList `json:"peer_address"`
	PeerIDType       string   `json:"peer_id_type"`
	PeerID           string   `json:"peer_id"`
	LocalAuth        string   `json:"local_auth"`
	LocalCert        string   `json:"local_cert"`
	PeerAuth         string   `json:"peer_auth"`
	PeerCA           string   `json:"peer_ca"`
	PeerCert         string   `json:"peer_cert"`
	PSK              string   `json:"psk"`
	PeerPSK          string   `json:"peer_psk"`
	// AuthMode is the form's one choice of authentication (D301): psk,
	// psk2 (a key for each direction) or certificate.
	AuthMode        string   `json:"-"`
	IKEProfile      string   `json:"ike_profile"`
	IPsecProfile    string   `json:"ipsec_profile"`
	TunnelInterface string   `json:"tunnel_interface"`
	ProxyIDFamily   string   `json:"proxy_id_family"`
	ProxyIDLocal    []string `json:"proxy_id_local"`
	ProxyIDRemote   []string `json:"proxy_id_remote"`
	Negotiation     string   `json:"negotiation"`
	Tags            []string `json:"tags"`
	NAT             []netNAT `json:"nat"`
	// Monitored: alerts when it goes down and up (D375).
	Monitored bool `json:"monitored"`
}

// authMode is the one choice of authentication a VPN Connection's
// settings stand for (D301).
func authMode(v vpnConn) string {
	switch {
	case v.LocalAuth == "certificate" || v.PeerAuth == "certificate":
		return "certificate"
	case v.PeerPSK != "":
		return "psk2"
	}
	return "psk"
}

// peerList is the peer's addresses as the API carries them (D300): a
// string when there is one, an array when there are several.
type peerList []string

func (p peerList) MarshalJSON() ([]byte, error) {
	if len(p) == 1 {
		return json.Marshal(p[0])
	}
	return json.Marshal([]string(p))
}

func (p *peerList) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*p = nil
		if s != "" {
			*p = peerList{s}
		}
		return nil
	}
	var l []string
	err := json.Unmarshal(b, &l)
	*p = l
	return err
}

// Peers are the peer's addresses, for a list box.
func (v vpnConn) Peers() []string { return v.PeerAddresses }

// Has reports whether the VPN Connection carries a tag.
func (v vpnConn) Has(tag string) bool { return has(v.Tags, tag) }

type vpnOutside struct {
	Label            string   `json:"label"`
	Addresses        []string `json:"addresses"`
	ClusterAddresses []string `json:"cluster_addresses"`
}

type vpnTunnel struct {
	Label         string   `json:"label"`
	ID            uint32   `json:"id"`
	VirtualRouter string   `json:"virtual_router"`
	Addresses     []string `json:"addresses"`
	// MTU (D389): 0 is the default. MTUTyped is what the form held when
	// that was no number, so that the form comes back with it.
	MTU      int      `json:"mtu"`
	MTUTyped string   `json:"-"`
	Comment  string   `json:"comment"`
	Tags     []string `json:"tags"`
	UsedBy   string   `json:"used_by"`
}

// MTUText is the MTU as the form's field shows it: empty for the default.
func (t vpnTunnel) MTUText() string {
	switch {
	case t.MTUTyped != "":
		return t.MTUTyped
	case t.MTU == 0:
		return ""
	}
	return strconv.Itoa(t.MTU)
}

type vpnData struct {
	apiError
	Connections   []vpnConn    `json:"connections"`
	Outside       []vpnOutside `json:"outside"`
	Tunnels       []vpnTunnel  `json:"tunnel_interfaces"`
	IKEProfiles   []string     `json:"ike_profiles"`
	IPsecProfiles []string     `json:"ipsec_profiles"`
	VRs           []string     `json:"virtual_routers"`
	Pending       bool         `json:"pending"`
	Certs         []string     `json:"certificates"`
	PeerCerts     []string     `json:"peer_certificates"`
	TrustedCAs    []string     `json:"trusted_cas"`
	Addresses     []objAddr    `json:"addresses"`
	Tags          []objTag     `json:"tags"`
	// Only is the tag the list is narrowed to; OnlyTunnels the same for
	// the list of Tunnel Interfaces.
	Only        string
	OnlyTunnels string

	// For the form.
	Tab            string // the part of the form that is shown
	New            bool
	Form           vpnConn
	HasKey         bool
	LocalAddresses []string
	// ClusterAddresses are the ones of LocalAddresses that belong to the cluster.
	ClusterAddresses []string
	FreeTunnels      []string
	IDTypes          []option
	NextTunnel       uint32
	// EditTunnel is the Tunnel Interface whose page is open (D191).
	EditTunnel                  *vpnTunnel
	NewTunnel                   bool   // the page adds one
	TunTab                      string // its open tab: "ip" or "tags"
	States, StateClass          map[string]string
	Live                        *tunnelJSON // the VPN Connection of the form, as it is now
	NewTunnelVR, NewTunnelAddrs string
	AdvancedOpen                bool
	HasPeerKey                  bool
}

type option struct{ Value, Text string }

var idTypes = []option{{"", "Automatic"}, {"ipv4", "IPv4 address"}, {"ipv6", "IPv6 address"}, {"fqdn", "Host name"},
	{"email", "E-mail address"}, {"dn", "Distinguished name"}, {"keyid", "Key ID"}}

const maxPerSide = 256 // Proxy ID lines read from a form

// Choices is what a drop-down of names offers: the names there are, and
// first the present value when it is not among them (a certificate that
// was deleted, or a list that could not be read), so that opening and
// saving the form never changes it silently.
func (d *vpnData) Choices(names []string, present string) []string {
	if present == "" || has(names, present) {
		return names
	}
	return append([]string{present}, names...)
}

// TagColor is the colour of a tag.
func (d *vpnData) TagColor(name string) string { return tagColor(d.Tags, name) }

// Object returns the address object a field names, or nil when the field
// holds an address itself.
func (d *vpnData) Object(name string) *objAddr {
	for i := range d.Addresses {
		if d.Addresses[i].Name == name {
			return &d.Addresses[i]
		}
	}
	return nil
}

// PeerObjects are the address objects a peer address may name: hosts and
// host names.
func (d *vpnData) PeerObjects() []objAddr {
	var out []objAddr
	for _, a := range d.Addresses {
		if a.Kind == "host" || a.Kind == "name" {
			out = append(out, a)
		}
	}
	return out
}

// ProxyObjects are the address objects a Proxy ID may name: hosts and
// networks.
func (d *vpnData) ProxyObjects() []objAddr {
	var out []objAddr
	for _, a := range d.Addresses {
		if a.Kind == "host" || a.Kind == "network" {
			out = append(out, a)
		}
	}
	return out
}

func lines(s string) []string {
	out := []string{}
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		if l = strings.TrimSpace(l); l != "" && len(out) < maxPerSide {
			out = append(out, l)
		}
	}
	return out
}

func (s *Server) loadVPN(tok string, p *page) *vpnData {
	d := &vpnData{}
	status, err := s.API.Do("GET", "/api/v1/vpn", tok, nil, d)
	switch {
	case err != nil:
		p.Error = "The VPN Connections could not be read."
	case status != http.StatusOK:
		p.Error = d.Message
	}
	p.Pending = d.Pending
	d.NextTunnel = 1
	for _, t := range d.Tunnels {
		if t.ID >= d.NextTunnel {
			d.NextTunnel = t.ID + 1
		}
	}
	d.IDTypes = idTypes
	return d
}

// states says, for each VPN Connection of the candidate, what it is doing
// now. One that is not in force yet has no state to report.
func (s *Server) states(tok string, d *vpnData) {
	d.States, d.StateClass = map[string]string{}, map[string]string{}
	tunnels, _ := s.liveStatus(tok, &page{})
	live := map[string]string{}
	for _, t := range tunnels {
		live[t.Name] = t.State
	}
	for _, c := range d.Connections {
		st, ok := live[c.Name]
		if !ok {
			st = "not committed yet"
		}
		d.States[c.Name], d.StateClass[c.Name] = st, stateClass(st)
	}
}

// liveOf fills in the live state of the VPN Connection of the form.
func (s *Server) liveOf(tok string, d *vpnData) {
	if d.New || d.Form.Name == "" {
		return
	}
	d.Live = &tunnelJSON{Name: d.Form.Name, State: "not committed yet"}
	tunnels, _ := s.liveStatus(tok, &page{})
	for i := range tunnels {
		if tunnels[i].Name == d.Form.Name {
			d.Live = &tunnels[i]
		}
	}
}

func (s *Server) vpnList(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "VPN Connections", "vpn")
	if !ok {
		return
	}
	p.VPN = s.loadVPN(tok, &p)
	p.VPN.Only = r.URL.Query().Get("tag")
	s.states(tok, p.VPN)
	// The filter box (D206): every word typed must be in the line, its
	// state included.
	p.FilterPath = "/vpn"
	if p.Query = strings.TrimSpace(r.URL.Query().Get("q")); p.Query != "" {
		kept := p.VPN.Connections[:0:0]
		for _, v := range p.VPN.Connections {
			if len(found([]string{findText(v) + " " + p.VPN.States[v.Name]}, p.Query)) == 1 {
				kept = append(kept, v)
			}
		}
		p.VPN.Connections = kept
	}
	p.Notice = map[string]string{"saved": "The change is saved to the candidate configuration.", "deleted": "The VPN Connection is deleted from the candidate configuration.",
		"tunnel": "The Tunnel Interface is saved to the candidate configuration."}[r.URL.Query().Get("done")]
	s.render(w, http.StatusOK, "vpn.html", p)
}

// prepare fills what the form's drop-downs offer for the values it holds.
func (d *vpnData) prepare() {
	// The Local Address list follows the Outside interface (D103): the
	// addresses of the chosen one, and no others.
	if d.Form.OutsideInterface == "" && len(d.Outside) > 0 {
		d.Form.OutsideInterface = d.Outside[0].Label
	}
	onList := false
	for _, o := range d.Outside {
		if o.Label == d.Form.OutsideInterface {
			// The interface's own addresses, then its cluster addresses (D248).
			d.LocalAddresses = append(append([]string{}, o.Addresses...), o.ClusterAddresses...)
			d.ClusterAddresses = o.ClusterAddresses
			for _, a := range d.LocalAddresses {
				onList = onList || a == d.Form.LocalAddress
			}
		}
	}
	// One address is selected (D104): the first, unless the present one
	// belongs to this interface.
	if !onList {
		d.Form.LocalAddress = ""
		if len(d.LocalAddresses) > 0 {
			d.Form.LocalAddress = d.LocalAddresses[0]
		}
	}
	// A Tunnel Interface that no other VPN Connection has taken.
	for _, t := range d.Tunnels {
		if t.UsedBy == "" || t.UsedBy == d.Form.Name {
			d.FreeTunnels = append(d.FreeTunnels, t.Label)
		}
	}
	// A new VPN Connection gets a Tunnel Interface of its own unless the
	// admin picks an existing free one.
	if d.Form.TunnelInterface == "" {
		d.Form.TunnelInterface = "new"
	}
	if d.NewTunnelVR == "" && len(d.VRs) > 0 {
		d.NewTunnelVR = d.VRs[0]
	}
	if d.Form.AuthMode == "" {
		d.Form.AuthMode = authMode(d.Form)
	}
	d.AdvancedOpen = d.Form.LocalID != "" || d.Form.PeerID != "" || d.Form.Comment != "" ||
		(d.Form.Negotiation != "" && d.Form.Negotiation != "initiate") ||
		(len(d.IKEProfiles) > 0 && d.Form.IKEProfile != "" && d.Form.IKEProfile != d.IKEProfiles[0]) ||
		(len(d.IPsecProfiles) > 0 && d.Form.IPsecProfile != "" && d.Form.IPsecProfile != d.IPsecProfiles[0])
}

func (s *Server) vpnEdit(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "VPN Connection", "vpn")
	if !ok {
		return
	}
	d := s.loadVPN(tok, &p)
	name := r.URL.Query().Get("name")
	d.New = name == ""
	if d.New {
		// What a new VPN Connection starts with (D105: IPv4 preselected).
		d.Form = vpnConn{Enabled: true, LocalAuth: "psk", PeerAuth: "psk", ProxyIDFamily: "ipv4", Negotiation: "initiate"}
		if len(d.IKEProfiles) > 0 {
			d.Form.IKEProfile = d.IKEProfiles[0]
		}
		if len(d.IPsecProfiles) > 0 {
			d.Form.IPsecProfile = d.IPsecProfiles[0]
		}
	} else {
		found := false
		for _, c := range d.Connections {
			if c.Name == name {
				d.Form, found = c, true
			}
		}
		if !found {
			http.Redirect(w, r, "/vpn", http.StatusSeeOther)
			return
		}
		d.HasKey, d.HasPeerKey = d.Form.PSK != "", d.Form.PeerPSK != ""
	}
	d.Tab = vpnTab(r.URL.Query().Get("tab"))
	// The name in the list leads to the status of the VPN Connection.
	if !d.New && r.URL.Query().Get("tab") == "" {
		d.Tab = "status"
	}
	if d.New && d.Tab == "status" {
		d.Tab = "general"
	}
	s.liveOf(tok, d)
	d.prepare()
	p.VPN = d
	s.render(w, http.StatusOK, "vpnedit.html", p)
}

// natRows reads the NAT tab: one rule per row of the form. A row that is
// ticked for removal, or left wholly empty (the spare rows), is not a rule.
func natRows(r *http.Request) []netNAT {
	out := []netNAT{}
	names, kinds, reals, seens := r.PostForm["nat_name"], r.PostForm["nat_kind"], r.PostForm["nat_real"], r.PostForm["nat_seen_as"]
	remove := map[string]bool{}
	for _, i := range r.PostForm["nat_remove"] {
		remove[i] = true
	}
	for i := range names {
		get := func(l []string) string {
			if i < len(l) {
				return strings.TrimSpace(l[i])
			}
			return ""
		}
		n := netNAT{Name: get(names), Real: get(reals), SeenAs: get(seens), Type: "static", Side: "local"}
		if remove[strconv.Itoa(i)] || (n.Name == "" && n.Real == "" && n.SeenAs == "") || len(out) >= maxPerSide {
			continue
		}
		switch get(kinds) {
		case "static-peer":
			n.Side = "peer"
		case "port":
			n.Type = "port"
		}
		out = append(out, n)
	}
	return out
}

// NATRows is what the NAT tab shows: the rules there are, then two spare
// rows to add into.
func (d *vpnData) NATRows() []netNAT {
	return append(append([]netNAT{}, d.Form.NAT...), netNAT{}, netNAT{})
}

// vpnTab is a tab of the VPN Connection form; General for anything else.
func vpnTab(t string) string {
	switch t {
	case "status", "auth", "crypto", "proxy", "nat", "alerting", "tags":
		return t
	case "ike", "ipsec": // the two tabs Crypto was made from
		return "crypto"
	}
	return "general"
}

func (s *Server) vpnSave(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "VPN Connection", "vpn")
	if !ok {
		return
	}
	d := s.loadVPN(tok, &p)
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	d.New = f("new") == "1"
	d.Form = vpnConn{
		Name: f("name"), Enabled: f("enabled") == "1", Comment: f("comment"),
		OutsideInterface: f("outside_interface"), LocalAddress: f("local_address"),
		LocalIDType: f("local_id_type"), LocalID: f("local_id"),
		PeerAddresses: listField(r, "peer_addresses", false), PeerIDType: f("peer_id_type"), PeerID: f("peer_id"),
		LocalAuth: f("local_auth"), LocalCert: f("local_cert"),
		PeerAuth: f("peer_auth"), PeerCA: f("peer_ca"), PeerCert: f("peer_cert"),
		PSK: r.PostFormValue("psk"), PeerPSK: r.PostFormValue("peer_psk"), AuthMode: f("auth_mode"),
		IKEProfile: f("ike_profile"), IPsecProfile: f("ipsec_profile"), TunnelInterface: f("tunnel_interface"),
		ProxyIDFamily: f("proxy_id_family"), ProxyIDLocal: listField(r, "proxy_id_local", true),
		ProxyIDRemote: listField(r, "proxy_id_remote", true), Negotiation: f("negotiation"), Tags: r.PostForm["tags"],
		NAT: natRows(r), Monitored: f("monitored") == "1",
	}
	// One choice for both sides (D301); a form of before sends the two.
	switch d.Form.AuthMode {
	case "psk", "psk2":
		d.Form.LocalAuth, d.Form.PeerAuth = "psk", "psk"
	case "certificate":
		d.Form.LocalAuth, d.Form.PeerAuth = "certificate", "certificate"
	default:
		d.Form.AuthMode = authMode(d.Form)
	}
	d.NewTunnelVR, d.NewTunnelAddrs = f("new_tunnel_vr"), f("new_tunnel_addresses")
	d.Tab = vpnTab(f("tab"))
	existing := false
	for _, c := range d.Connections {
		if c.Name == d.Form.Name {
			existing = true
			d.HasKey, d.HasPeerKey = c.PSK != "", c.PeerPSK != ""
		}
	}
	again := func(status int) {
		s.liveOf(tok, d)
		d.prepare()
		p.VPN = d
		s.render(w, status, "vpnedit.html", p)
	}
	path := "/api/v1/vpn/" + url.PathEscape(d.Form.Name)
	// A tab was chosen without the script: redraw with everything typed so
	// far, that tab open. Nothing is saved.
	if t, ok := strings.CutPrefix(r.PostFormValue("action"), "tab-"); ok {
		d.Tab = vpnTab(t)
		again(http.StatusOK)
		return
	}
	switch r.PostFormValue("action") {
	case "refresh":
		// The Outside interface changed: redraw with its addresses.
		again(http.StatusOK)
		return
	case "delete":
		var ans configResult
		status, err := s.API.Do("DELETE", path, tok, nil, &ans)
		if err != nil || status != http.StatusOK {
			p.Error = "The VPN Connection could not be deleted. " + ans.Message
			again(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/vpn?done=deleted", http.StatusSeeOther)
		return
	case "save":
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if d.Form.Name == "" {
		p.Error = "Give the VPN Connection a name."
		d.Tab = "general"
		again(http.StatusOK)
		return
	}
	if d.New && existing {
		p.Error = fmt.Sprintf("A VPN Connection named %s exists already.", d.Form.Name)
		again(http.StatusOK)
		return
	}
	// An empty key field keeps the key there is; the API takes the
	// placeholder to mean exactly that.
	if d.Form.PSK == "" && d.HasKey {
		d.Form.PSK = "********"
	}
	if d.Form.PeerPSK == "" && d.HasPeerKey {
		d.Form.PeerPSK = "********"
	}
	switch d.Form.AuthMode {
	case "certificate":
		d.Form.PSK, d.Form.PeerPSK = "", ""
	case "psk":
		d.Form.PeerPSK = "" // one key: the peer's own is removed
	}
	// "Create a new one": the Tunnel Interface is made first, then named
	// in the VPN Connection.
	if d.Form.TunnelInterface == "new" {
		var tans configResult
		tstatus, terr := s.API.Do("PUT", fmt.Sprintf("/api/v1/tunnel-interfaces/%d", d.NextTunnel), tok, map[string]any{
			"virtual_router": d.NewTunnelVR, "addresses": lines(strings.ReplaceAll(d.NewTunnelAddrs, ",", "\n")), "comment": ""}, &tans)
		if terr != nil || tstatus != http.StatusOK {
			p.Error = "The Tunnel Interface could not be created. " + tans.Message
			d.Form.PSK, d.Form.PeerPSK = "", ""
			again(http.StatusOK)
			return
		}
		d.Form.TunnelInterface = fmt.Sprintf("TUN-%04d", d.NextTunnel)
	}
	var ans configResult
	status, err := s.API.Do("PUT", path, tok, d.Form, &ans)
	d.Form.PSK, d.Form.PeerPSK = "", ""
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case !ans.Saved:
		p.Error = strings.Join(ans.Problems, " ")
	case len(ans.Problems) > 0:
		// Saved, with problems: the form stays open on them.
		d.New, d.HasKey = false, d.HasKey || r.PostFormValue("psk") != ""
		d.HasPeerKey = d.Form.AuthMode == "psk2" && (d.HasPeerKey || r.PostFormValue("peer_psk") != "")
		p.Problems, p.Pending = ans.Problems, true
	default:
		http.Redirect(w, r, "/vpn?done=saved", http.StatusSeeOther)
		return
	}
	again(http.StatusOK)
}

func (s *Server) tunnels(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Tunnel Interfaces", "tunnels")
	if !ok {
		return
	}
	id := strings.TrimSpace(r.PostFormValue("id"))
	path := "/api/v1/tunnel-interfaces/" + url.PathEscape(id)
	var ans configResult
	var status int
	var err error
	edit := vpnTunnel{VirtualRouter: strings.TrimSpace(r.PostFormValue("virtual_router")), Addresses: listField(r, "addresses", true),
		Comment: strings.TrimSpace(r.PostFormValue("comment")), Tags: tagsOf(r.PostForm)}
	// The MTU (D389): empty is the default. What is no number is said
	// before anything is sent.
	badMTU := false
	if typed := strings.TrimSpace(r.PostFormValue("mtu")); typed != "" {
		if n, err := strconv.Atoi(typed); err == nil && n >= 0 {
			edit.MTU = n
		} else {
			edit.MTUTyped, badMTU = typed, true
		}
	}
	action, tab := r.PostFormValue("action"), tunTab(r.PostFormValue("tab"))
	// Another tab, without the script: the form as it was typed.
	if t, ok := strings.CutPrefix(action, "tab-"); ok {
		p.VPN = s.loadVPN(tok, &p)
		n, _ := strconv.ParseUint(id, 10, 32)
		edit.ID, edit.Label = uint32(n), fmt.Sprintf("TUN-%04d", n)
		p.VPN.NewTunnel = r.PostFormValue("new") == "1"
		for _, x := range p.VPN.Tunnels {
			if x.ID == edit.ID {
				edit.UsedBy = x.UsedBy
			}
		}
		p.VPN.EditTunnel, p.VPN.TunTab = &edit, tunTab(t)
		s.render(w, http.StatusOK, "tunneledit.html", p)
		return
	}
	switch {
	case action == "delete":
		status, err = s.API.Do("DELETE", path, tok, nil, &ans)
	case badMTU:
		status, tab = http.StatusOK, "advanced"
		ans.Problems = []string{"The MTU must be a number, from 1280 to 9216. Leave the field empty for the default."}
	default:
		status, err = s.API.Do("PUT", path, tok, map[string]any{
			"virtual_router": edit.VirtualRouter, "addresses": edit.Addresses, "mtu": edit.MTU, "comment": edit.Comment, "tags": edit.Tags}, &ans)
	}
	if err == nil && status == http.StatusOK && len(ans.Problems) == 0 {
		http.Redirect(w, r, "/interfaces/tunnel?done=saved", http.StatusSeeOther)
		return
	}
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	default:
		p.Problems = ans.Problems
	}
	p.VPN = s.loadVPN(tok, &p)
	// The form comes back with what was typed.
	if r.PostFormValue("action") == "add" {
		n, _ := strconv.ParseUint(id, 10, 32)
		edit.ID = uint32(n)
		p.VPN.EditTunnel, p.VPN.NewTunnel, p.VPN.TunTab = &edit, true, tab
		s.render(w, http.StatusOK, "tunneledit.html", p)
		return
	}
	if r.PostFormValue("action") == "save" {
		for _, t := range p.VPN.Tunnels {
			if strconv.FormatUint(uint64(t.ID), 10) == id {
				edit.Label, edit.ID, edit.UsedBy = t.Label, t.ID, t.UsedBy
				p.VPN.EditTunnel = &edit
			}
		}
		if p.VPN.EditTunnel != nil {
			p.VPN.TunTab = tab
			s.render(w, http.StatusOK, "tunneledit.html", p)
			return
		}
	}
	s.render(w, http.StatusOK, "tunnels.html", p)
}

// tunnelEditPage is the page of one Tunnel Interface: its Virtual Router,
// comment and addresses (D191).
func (s *Server) tunnelEditPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Tunnel Interface", "tunnels")
	if !ok {
		return
	}
	p.VPN = s.loadVPN(tok, &p)
	for i := range p.VPN.Tunnels {
		if t := &p.VPN.Tunnels[i]; strconv.FormatUint(uint64(t.ID), 10) == r.URL.Query().Get("id") {
			p.VPN.EditTunnel = t
		}
	}
	if p.VPN.EditTunnel == nil {
		http.Redirect(w, r, "/interfaces/tunnel", http.StatusSeeOther)
		return
	}
	p.VPN.TunTab = tunTab(r.URL.Query().Get("tab"))
	s.render(w, http.StatusOK, "tunneledit.html", p)
}

func tunTab(t string) string {
	if t == "tags" || t == "advanced" {
		return t
	}
	return "ip"
}

// tunnelAddPage is the form for a new Tunnel Interface.
func (s *Server) tunnelAddPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Add Tunnel Interface", "tunnels")
	if !ok {
		return
	}
	p.VPN = s.loadVPN(tok, &p)
	p.VPN.EditTunnel, p.VPN.NewTunnel, p.VPN.TunTab = &vpnTunnel{ID: p.VPN.NextTunnel}, true, "ip"
	if len(p.VPN.VRs) > 0 {
		p.VPN.EditTunnel.VirtualRouter = p.VPN.VRs[0]
	}
	s.render(w, http.StatusOK, "tunneledit.html", p)
}

// tunnelsPage lists the Tunnel Interfaces and adds one (Network,
// Interfaces, Tunnel; D190).
func (s *Server) tunnelsPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Tunnel Interfaces", "tunnels")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration."
	}
	p.VPN = s.loadVPN(tok, &p)
	// Narrowed to a tag (D203).
	if only := r.URL.Query().Get("tag"); only != "" {
		p.VPN.OnlyTunnels = only
		kept := p.VPN.Tunnels[:0:0]
		for _, t := range p.VPN.Tunnels {
			if has(t.Tags, only) {
				kept = append(kept, t)
			}
		}
		p.VPN.Tunnels = kept
	}
	p.FilterPath = "/interfaces/tunnel"
	if p.Query = strings.TrimSpace(r.URL.Query().Get("q")); p.Query != "" {
		p.VPN.Tunnels = found(p.VPN.Tunnels, p.Query)
	}
	s.render(w, http.StatusOK, "tunnels.html", p)
}

// commit puts the candidate in force, from the bar on any page or from the
// Changes page, and shows what was done.
func (s *Server) commit(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Changes", "changes")
	if !ok {
		return
	}
	var c configResult
	status, err := s.API.Do("POST", "/api/v1/config/commit", tok, map[string]string{}, &c)
	switch {
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = c.Message
	case c.OK:
		p.Report = c.Report
		if p.Report == nil {
			p.Report = []string{"No change was necessary."}
		}
		if c.ConfirmSeconds > 0 {
			// The filter lets a connection that is already open continue,
			// so this one must end: the next page then arrives over a new
			// connection, which is what a confirmation has to show.
			w.Header().Set("Connection", "close")
		}
	default:
		p.Error, p.Problems = c.Message, c.Problems
	}
	s.showChanges(w, tok, p)
}

// OnCluster reports whether an address offered as Local Address is a
// cluster address: a tunnel on it is a Failover tunnel (D248).
func (d *vpnData) OnCluster(addr string) bool { return has(d.ClusterAddresses, addr) }
