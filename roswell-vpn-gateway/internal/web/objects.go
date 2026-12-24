// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// The Objects tree: what VPN Connections are built from, defined before it
// is used. Crypto profiles and the three kinds of certificate object.

type algJSON struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Note  string `json:"note"`
	AEAD  bool   `json:"aead"`
	// Unsupported: the strongSwan installed on this gateway does not have
	// it (D278). Set from the list that comes with the catalog.
	Unsupported bool `json:"-"`
}

// algChoice is one tick box of a profile form.
type algChoice struct {
	algJSON
	Checked bool
}

type ikeProf struct {
	Name          string   `json:"name"`
	Version       int      `json:"version"`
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
	// No DPD timeout: it is IKEv1's (D328), and the form has no field for
	// it (D333). Saving a profile drops one an earlier release kept.
	DPDAction  string   `json:"dpd_action"`
	Aggressive bool     `json:"aggressive"`
	Comment    string   `json:"comment"`
	Builtin    bool     `json:"builtin"`
	UsedBy     []string `json:"used_by"`
}

// VersionText is the IKE version in words.
func (p ikeProf) VersionText() string {
	switch p.Version {
	case 1:
		return "IKEv1"
	case 2:
		return "IKEv2"
	}
	return "IKEv2 preferred"
}

type ipsecProf struct {
	Name         string   `json:"name"`
	Encryption   []string `json:"encryption"`
	Integrity    []string `json:"integrity"`
	PFSDH        string   `json:"pfs_dh"`
	AdditionalKE []string `json:"additional_ke"`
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

type profData struct {
	apiError
	IKE        []ikeProf   `json:"ike"`
	IPsec      []ipsecProf `json:"ipsec"`
	Pending    bool        `json:"pending"`
	Algorithms struct {
		Encryption []algJSON `json:"encryption"`
		Integrity  []algJSON `json:"integrity"`
		DH         []algJSON `json:"dh"`
		PQ         []algJSON `json:"pq"`
	} `json:"algorithms"`
	// Unsupported are the keywords the installed strongSwan does not have.
	Unsupported []string `json:"unsupported"`

	// For the pages.
	Kind      string // ike | ipsec
	New       bool
	FormIKE   ikeProf
	FormIPsec ipsecProf
	// CloneOf names the profile a new one was copied from.
	CloneOf string
}

// Labels writes algorithm keywords the way commercial gateways name them.
func (d *profData) Labels(names []string) string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		out = append(out, d.Label(n))
	}
	return strings.Join(out, ", ")
}

// Lacks names the algorithms among the given ones that the strongSwan
// installed on this gateway does not have, "" when it has them all (D278).
// It is asked about what the IKE daemon negotiates with: everything of an
// IKE Crypto Profile, and of an IPSec one the key exchanges for new keys
// (the PFS group and its post-quantum method). What encrypts the traffic
// in the tunnel is the kernel's.
func (d *profData) Lacks(lists ...[]string) string {
	var out []string
	seen := map[string]bool{}
	for _, names := range lists {
		for _, n := range names {
			if !seen[n] && slices.Contains(d.Unsupported, n) {
				out, seen[n] = append(out, d.Label(n)), true
			}
		}
	}
	return strings.Join(out, ", ")
}

// LacksIPsec is Lacks for an IPSec Crypto Profile: its key exchanges for
// new keys.
func (d *profData) LacksIPsec(p ipsecProf) string { return d.Lacks([]string{p.PFSDH}, p.AdditionalKE) }

// Label is the shown name of one algorithm keyword.
func (d *profData) Label(name string) string {
	for _, cat := range [][]algJSON{d.Algorithms.Encryption, d.Algorithms.Integrity, d.Algorithms.DH, d.Algorithms.PQ} {
		for _, a := range cat {
			if a.Name == name {
				return a.Label
			}
		}
	}
	return name
}

// choices lists a catalog for a form: the chosen algorithms first, in
// their order, because the order is the order of preference; then the
// rest. The form sends them back in the order shown.
func choices(cat []algJSON, chosen []string) []algChoice {
	var out []algChoice
	seen := map[string]bool{}
	for _, c := range chosen {
		for _, a := range cat {
			if a.Name == c && !seen[c] {
				out, seen[c] = append(out, algChoice{a, true}), true
			}
		}
	}
	for _, a := range cat {
		if !seen[a.Name] {
			out = append(out, algChoice{a, false})
		}
	}
	return out
}

// Encryptions, Integrities, DHGroups and PQs are the tick boxes of the form
// that is open.
func (d *profData) Encryptions() []algChoice {
	if d.Kind == "ike" {
		return choices(d.Algorithms.Encryption, d.FormIKE.Encryption)
	}
	return choices(d.Algorithms.Encryption, d.FormIPsec.Encryption)
}

func (d *profData) Integrities() []algChoice {
	if d.Kind == "ike" {
		return choices(d.Algorithms.Integrity, d.FormIKE.Integrity)
	}
	return choices(d.Algorithms.Integrity, d.FormIPsec.Integrity)
}

func (d *profData) DHGroups() []algChoice { return choices(d.Algorithms.DH, d.FormIKE.DH) }

// PQs are the post-quantum methods: of the IKE SA in an IKE profile, of a
// rekey in an IPSec profile (D333).
func (d *profData) PQs() []algChoice {
	if d.Kind == "ike" {
		return choices(d.Algorithms.PQ, d.FormIKE.AdditionalKE)
	}
	return choices(d.Algorithms.PQ, d.FormIPsec.AdditionalKE)
}

func (s *Server) loadProfiles(tok string, p *page, kind string) *profData {
	d := &profData{Kind: kind}
	status, err := s.API.Do("GET", "/api/v1/profiles", tok, nil, d)
	switch {
	case err != nil:
		p.Error = "The configuration could not be read."
	case status != http.StatusOK:
		p.Error = d.Message
	}
	p.Pending = d.Pending
	for _, cat := range []*[]algJSON{&d.Algorithms.Encryption, &d.Algorithms.Integrity, &d.Algorithms.DH, &d.Algorithms.PQ} {
		for i := range *cat {
			(*cat)[i].Unsupported = slices.Contains(d.Unsupported, (*cat)[i].Name)
		}
	}
	return d
}

// profileKind maps the page's address to the kind of profile, its title
// and its menu entry.
func profileKind(r *http.Request) (kind, title, section, path string) {
	if strings.HasPrefix(r.URL.Path, "/objects/ipsec-crypto") {
		return "ipsec", "IPSec Crypto Profiles", "ipsec-crypto", "/objects/ipsec-crypto"
	}
	return "ike", "IKE Crypto Profiles", "ike-crypto", "/objects/ike-crypto"
}

func (s *Server) profilesPage(w http.ResponseWriter, r *http.Request) {
	kind, title, section, _ := profileKind(r)
	tok, p, ok := s.authed(w, r, title, section)
	if !ok {
		return
	}
	p.Prof = s.loadProfiles(tok, &p, kind)
	if n := map[string]string{"saved": "The change is saved to the candidate configuration.", "deleted": "The profile is removed from the candidate configuration."}[r.URL.Query().Get("done")]; n != "" {
		p.Notice = n
	}
	s.render(w, http.StatusOK, "profiles.html", p)
}

// profileEdit opens the form: for one of the admin's own profiles, for a
// copy of any profile, or empty.
func (s *Server) profileEdit(w http.ResponseWriter, r *http.Request) {
	kind, title, section, path := profileKind(r)
	tok, p, ok := s.authed(w, r, title, section)
	if !ok {
		return
	}
	d := s.loadProfiles(tok, &p, kind)
	// The tab of the form that is open (D381); the template checks it.
	p.Sub = r.URL.Query().Get("tab")
	name, clone := r.URL.Query().Get("name"), r.URL.Query().Get("clone")
	d.New = true
	// A new profile starts as the first built-in one, which is the default.
	want := clone
	if name != "" {
		want = name
	}
	if kind == "ike" {
		for _, x := range d.IKE {
			if x.Name == want || (want == "" && x.Builtin && d.FormIKE.Name == "") {
				d.FormIKE = x
			}
		}
		if name != "" && d.FormIKE.Name == name && !d.FormIKE.Builtin {
			d.New = false
		} else {
			d.CloneOf, d.FormIKE.Name, d.FormIKE.Comment = clone, "", ""
		}
	} else {
		for _, x := range d.IPsec {
			if x.Name == want || (want == "" && x.Builtin && d.FormIPsec.Name == "") {
				d.FormIPsec = x
			}
		}
		if name != "" && d.FormIPsec.Name == name && !d.FormIPsec.Builtin {
			d.New = false
		} else {
			d.CloneOf, d.FormIPsec.Name, d.FormIPsec.Comment = clone, "", ""
		}
	}
	if name != "" && d.New {
		http.Redirect(w, r, path, http.StatusSeeOther)
		return
	}
	p.Prof = d
	s.render(w, http.StatusOK, "profileedit.html", p)
}

func (s *Server) profileSave(w http.ResponseWriter, r *http.Request) {
	kind, title, section, path := profileKind(r)
	tok, p, ok := s.action(w, r, title, section)
	if !ok {
		return
	}
	f := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	on := func(k string) bool { return r.PostFormValue(k) != "" }
	name := f("name")
	api := "/api/v1/ike-profiles/"
	if kind == "ipsec" {
		api = "/api/v1/ipsec-profiles/"
	}
	api += url.PathEscape(name)
	isNew := f("new") == "1"
	var form any
	d := &profData{}
	fill := func() {
		d = s.loadProfiles(tok, &p, kind)
		d.New = isNew
	}
	var ike ikeProf
	var esp ipsecProf
	if kind == "ike" {
		version, _ := strconv.Atoi(f("version"))
		ike = ikeProf{Name: name, Version: version, Encryption: r.PostForm["encryption"], Integrity: r.PostForm["integrity"], DH: r.PostForm["dh"],
			AdditionalKE: r.PostForm["additional_ke"], PQRequired: on("pq_required"), Lifetime: f("lifetime"), ForceEncap: on("force_encap"),
			Fragmentation: on("fragmentation"), DPD: on("dpd"), DPDInterval: f("dpd_interval"), DPDAction: f("dpd_action"),
			Aggressive: on("aggressive"), Comment: f("comment")}
		for _, l := range []*[]string{&ike.Encryption, &ike.Integrity, &ike.DH, &ike.AdditionalKE} {
			if *l == nil {
				*l = []string{}
			}
		}
		form = ike
	} else {
		window, _ := strconv.Atoi(f("replay_window"))
		esp = ipsecProf{Name: name, Encryption: r.PostForm["encryption"], Integrity: r.PostForm["integrity"], PFSDH: f("pfs_dh"),
			AdditionalKE: r.PostForm["additional_ke"], PQRequired: on("pq_required"), Lifetime: f("lifetime"),
			AntiReplay: on("anti_replay"), ReplayWindow: window, CopyDF: on("copy_df"), CopyTOS: on("copy_tos"), Comment: f("comment")}
		for _, l := range []*[]string{&esp.Encryption, &esp.Integrity, &esp.AdditionalKE} {
			if *l == nil {
				*l = []string{}
			}
		}
		form = esp
	}
	again := func() {
		fill()
		d.FormIKE, d.FormIPsec = ike, esp
		p.Prof = d
		s.render(w, http.StatusOK, "profileedit.html", p)
	}
	// The tab that was open, or the one asked for: without the script a
	// tab is a button that sends the form, which comes back as typed with
	// that tab open, and nothing is saved (D381).
	p.Sub = f("tab")
	if t, ok := strings.CutPrefix(r.PostFormValue("action"), "tab-"); ok {
		p.Sub = t
		again()
		return
	}
	var ans configResult
	switch r.PostFormValue("action") {
	case "delete":
		status, err := s.API.Do("DELETE", api, tok, nil, &ans)
		if !p.result(status, err, ans) && len(ans.Problems) == 0 {
			again()
			return
		}
		http.Redirect(w, r, path+"?done=deleted", http.StatusSeeOther)
	case "save":
		if name == "" {
			p.Error = "Give the profile a name."
			again()
			return
		}
		if isNew {
			fill()
			taken := false
			for _, x := range d.IKE {
				taken = taken || (kind == "ike" && x.Name == name)
			}
			for _, x := range d.IPsec {
				taken = taken || (kind == "ipsec" && x.Name == name)
			}
			if taken {
				p.Error = "A profile with the name " + name + " exists already. Give this profile a different name."
				again()
				return
			}
		}
		status, err := s.API.Do("PUT", api, tok, form, &ans)
		if p.result(status, err, ans) {
			http.Redirect(w, r, path+"?done=saved", http.StatusSeeOther)
			return
		}
		// Saved with problems: from now on it is an existing profile.
		// Not saved (a time that cannot be read): say only that.
		if ans.Saved {
			isNew = false
		} else if len(ans.Problems) > 0 {
			p.Error, p.Problems = strings.Join(ans.Problems, " "), nil
		}
		again()
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
	}
}

// pkiView maps the page's address to one of the three kinds of certificate
// object.
func pkiView(r *http.Request) (view, title, section string) {
	switch r.URL.Path {
	case "/objects/cas":
		return "cas", "Certificate Authorities", "cas"
	case "/objects/trusted-cas":
		return "trusted", "Trusted CAs", "trusted-cas"
	}
	return "certs", "Certificates", "certificates"
}

// inView reports whether a certificate object of a kind belongs on a page:
// this gateway's and single peers' certificates, the gateway's own CAs, or
// the CAs it trusts.
func inView(view, kind string) bool {
	switch view {
	case "cas":
		return kind == "ca"
	case "trusted":
		return kind == "trusted"
	}
	return kind == "cert" || kind == "peer"
}
