// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"slices"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/model"
)

// IKEProfile is an IKE Crypto Profile as the API carries it. Algorithms are
// strongSwan's keywords; the list under "algorithms" gives the names to
// show for them. Times are written like 8h, 30m or 45s.
type IKEProfile struct {
	Name          string   `json:"name"`
	Version       int      `json:"version"` // 2, 1, or 0 for IKEv2 preferred
	Encryption    []string `json:"encryption"`
	Integrity     []string `json:"integrity"`
	DH            []string `json:"dh"`
	AdditionalKE  []string `json:"additional_ke"`
	PQRequired    bool     `json:"pq_required"`
	Lifetime      string   `json:"lifetime"`
	ForceEncap    bool     `json:"force_encap"`
	Fragmentation bool     `json:"fragmentation"`
	DPD           bool     `json:"dpd"`
	DPDInterval   string   `json:"dpd_interval"`
	DPDTimeout    string   `json:"dpd_timeout"`
	DPDAction     string   `json:"dpd_action"`
	Aggressive    bool     `json:"aggressive"`
	Comment       string   `json:"comment"`
	// Read only.
	Builtin bool     `json:"builtin"`
	UsedBy  []string `json:"used_by"`
}

// IPsecProfile is an IPSec Crypto Profile as the API carries it.
type IPsecProfile struct {
	Name         string   `json:"name"`
	Encryption   []string `json:"encryption"`
	Integrity    []string `json:"integrity"`
	PFSDH        string   `json:"pfs_dh"`        // empty: no PFS
	AdditionalKE []string `json:"additional_ke"` // post-quantum key exchange of a rekey (D333)
	PQRequired   bool     `json:"pq_required"`
	Lifetime     string   `json:"lifetime"`
	AntiReplay   bool     `json:"anti_replay"`
	ReplayWindow int      `json:"replay_window"`
	CopyDF       bool     `json:"copy_df"`
	CopyTOS      bool     `json:"copy_tos"`
	Comment      string   `json:"comment"`
	Builtin      bool     `json:"builtin"`
	UsedBy       []string `json:"used_by"`
}

// Algorithm is one choice of a profile form.
type Algorithm struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Note  string `json:"note"`
	AEAD  bool   `json:"aead"`
}

func algorithms(cat []model.Alg) []Algorithm {
	out := []Algorithm{}
	for _, a := range cat {
		out = append(out, Algorithm{a.Name, a.Label, a.Note, a.AEAD})
	}
	return out
}

func ikeOut(p model.IKEProfile, used []string) IKEProfile {
	return IKEProfile{Name: p.Name, Version: p.Version, Encryption: list(p.Encryption), Integrity: list(p.Integrity), DH: list(p.DH),
		AdditionalKE: list(p.AdditionalKE), PQRequired: p.PQRequired, Lifetime: p.Lifetime.String(), ForceEncap: p.ForceEncap,
		Fragmentation: p.Fragmentation, DPD: p.DPD.Enabled, DPDInterval: p.DPD.Interval.String(), DPDTimeout: p.DPD.Timeout.String(),
		DPDAction: p.DPD.Action, Aggressive: p.Aggressive, Comment: p.Comment, Builtin: p.Builtin, UsedBy: list(used)}
}

func ipsecOut(p model.IPsecProfile, used []string) IPsecProfile {
	return IPsecProfile{Name: p.Name, Encryption: list(p.Encryption), Integrity: list(p.Integrity), PFSDH: p.PFSDH, AdditionalKE: list(p.AdditionalKE),
		PQRequired: p.PQRequired, Lifetime: p.Lifetime.String(), AntiReplay: p.AntiReplay.Enabled, ReplayWindow: p.AntiReplay.Window, CopyDF: p.CopyDF, CopyTOS: p.CopyTOS, Comment: p.Comment,
		Builtin: p.Builtin, UsedBy: list(used)}
}

// profilesGet returns the crypto profiles of the candidate, the admin's own
// first and then the built-in ones, each with the VPN Connections that use
// it, and the algorithms a profile may name.
func (s *Server) profilesGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	ikeUse, espUse := map[string][]string{}, map[string][]string{}
	for _, v := range c.VPNConnections {
		ikeUse[v.IKEProfile] = append(ikeUse[v.IKEProfile], v.Name)
		espUse[v.IPsecProfile] = append(espUse[v.IPsecProfile], v.Name)
	}
	ike, esp := []IKEProfile{}, []IPsecProfile{}
	own := map[string]bool{}
	for _, p := range c.IKEProfiles {
		p.Builtin = false
		ike, own[p.Name] = append(ike, ikeOut(p, ikeUse[p.Name])), true
	}
	for _, p := range model.BuiltinIKEProfiles() {
		if !own[p.Name] {
			ike = append(ike, ikeOut(p, ikeUse[p.Name]))
		}
	}
	own = map[string]bool{}
	for _, p := range c.IPsecProfiles {
		p.Builtin = false
		esp, own[p.Name] = append(esp, ipsecOut(p, espUse[p.Name])), true
	}
	for _, p := range model.BuiltinIPsecProfiles() {
		if !own[p.Name] {
			esp = append(esp, ipsecOut(p, espUse[p.Name]))
		}
	}
	// What the installed strongSwan cannot negotiate (D278). Nothing is
	// marked while no IKE daemon runs to be asked.
	unsupported := []string{}
	if resp, err := s.Backend(control.Request{Op: control.OpIKEAlgs}); err == nil && resp != nil && resp.Error == "" {
		unsupported = append(unsupported, resp.Missing...)
	}
	reply(w, http.StatusOK, map[string]any{"ike": ike, "ipsec": esp, "pending": pending, "unsupported": unsupported,
		"algorithms": map[string]any{"encryption": algorithms(model.Encryptions), "integrity": algorithms(model.Integrities),
			"dh": algorithms(model.DHGroups), "pq": algorithms(model.PQKEMs)}})
}

// times reads the times of a profile; the first that cannot be read is
// reported by the name of its field.
func times(w http.ResponseWriter, pairs ...any) bool {
	for i := 0; i+2 < len(pairs); i += 3 {
		d, err := model.ParseDuration(pairs[i+1].(string))
		if err != nil {
			reply(w, http.StatusOK, map[string]any{"saved": false, "problems": []string{pairs[i].(string) + ": write a time like 8h, 30m or 45s"}})
			return false
		}
		*(pairs[i+2].(*model.Duration)) = d
	}
	return true
}

// builtinName refuses a profile of one's own under a built-in profile's
// name (SPEC §5). The commit refuses it too, but a name that a built-in
// took later is renamed when the candidate is read (D339): the commit would
// not see it, and the profile would be saved under another name.
func builtinName(w http.ResponseWriter, kind, name string, builtins []string) bool {
	if !slices.Contains(builtins, name) {
		return false
	}
	reply(w, http.StatusOK, map[string]any{"saved": false, "problems": []string{kind + " " + name + ": this is the name of a built-in profile. Give the copy a different name"}})
	return true
}

// ikeProfilePut adds an IKE Crypto Profile or replaces one of the admin's
// own. What the form does not carry (an explicit PRF, tags) is kept.
func (s *Server) ikeProfilePut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in IKEProfile
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	var builtins []string
	for _, p := range model.BuiltinIKEProfiles() {
		builtins = append(builtins, p.Name)
	}
	if builtinName(w, "IKE Crypto Profile", in.Name, builtins) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := model.IKEProfile{Name: in.Name, NATTraversal: true}
	at := -1
	for i := range c.IKEProfiles {
		if c.IKEProfiles[i].Name == in.Name {
			n, at = c.IKEProfiles[i], i
		}
	}
	n.Version, n.Encryption, n.Integrity, n.DH, n.AdditionalKE = in.Version, in.Encryption, in.Integrity, in.DH, in.AdditionalKE
	n.PQRequired, n.ForceEncap, n.Fragmentation, n.Aggressive, n.Comment = in.PQRequired, in.ForceEncap, in.Fragmentation, in.Aggressive, in.Comment
	n.DPD.Enabled, n.DPD.Action = in.DPD, in.DPDAction
	if !times(w, "Lifetime", in.Lifetime, &n.Lifetime, "DPD interval", in.DPDInterval, &n.DPD.Interval, "DPD timeout", in.DPDTimeout, &n.DPD.Timeout) {
		return
	}
	if at >= 0 {
		c.IKEProfiles[at] = n
	} else {
		c.IKEProfiles = append(c.IKEProfiles, n)
	}
	s.store(w, r, sess, c)
}

// ipsecProfilePut adds an IPSec Crypto Profile or replaces one of the
// admin's own.
func (s *Server) ipsecProfilePut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in IPsecProfile
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	var builtins []string
	for _, p := range model.BuiltinIPsecProfiles() {
		builtins = append(builtins, p.Name)
	}
	if builtinName(w, "IPSec Crypto Profile", in.Name, builtins) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := model.IPsecProfile{Name: in.Name, Protocol: "esp"}
	at := -1
	for i := range c.IPsecProfiles {
		if c.IPsecProfiles[i].Name == in.Name {
			n, at = c.IPsecProfiles[i], i
		}
	}
	n.Encryption, n.Integrity, n.PFSDH, n.Comment = in.Encryption, in.Integrity, in.PFSDH, in.Comment
	n.AdditionalKE, n.PQRequired = in.AdditionalKE, in.PQRequired
	n.AntiReplay = model.AntiReplay{Enabled: in.AntiReplay, Window: in.ReplayWindow}
	n.CopyDF, n.CopyTOS = in.CopyDF, in.CopyTOS
	if !times(w, "Lifetime", in.Lifetime, &n.Lifetime) {
		return
	}
	if at >= 0 {
		c.IPsecProfiles[at] = n
	} else {
		c.IPsecProfiles = append(c.IPsecProfiles, n)
	}
	s.store(w, r, sess, c)
}

// profileDelete removes one of the admin's own profiles. A profile still
// named by a VPN Connection goes all the same; the commit is then refused
// until the VPN Connection names another.
func (s *Server) profileDelete(kind string) func(http.ResponseWriter, *http.Request, *session) {
	return func(w http.ResponseWriter, r *http.Request, sess *session) {
		if !s.need(w, sess, canWrite) {
			return
		}
		c, _, ok := s.load(w, sess, "candidate")
		if !ok {
			return
		}
		name, found := r.PathValue("name"), false
		if kind == "ike" {
			kept := c.IKEProfiles[:0]
			for _, p := range c.IKEProfiles {
				if p.Name != name {
					kept = append(kept, p)
				}
			}
			found, c.IKEProfiles = len(kept) != len(c.IKEProfiles), kept
		} else {
			kept := c.IPsecProfiles[:0]
			for _, p := range c.IPsecProfiles {
				if p.Name != name {
					kept = append(kept, p)
				}
			}
			found, c.IPsecProfiles = len(kept) != len(c.IPsecProfiles), kept
		}
		if !found {
			fail(w, http.StatusNotFound, "not_found", "there is no profile with that name. You cannot delete a built-in profile")
			return
		}
		s.store(w, r, sess, c)
	}
}
