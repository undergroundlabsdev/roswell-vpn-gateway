// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
)

// The Web Certificate tab of Management (D346): the certificates the web
// interface shows browsers, this gateway's own (in a cluster, the member
// the Gateway bar names): a classical one, always, and optionally an
// ML-DSA one for browsers that offer ML-DSA.

type webCertChoice struct {
	Name     string   `json:"name"`
	Subject  string   `json:"subject"`
	KeyType  string   `json:"key_type"`
	NotAfter string   `json:"not_after"`
	Names    []string `json:"names"`
	MLDSA    bool     `json:"mldsa"`
	Warning  string   `json:"warning"`
}

type webCertData struct {
	Gateway   string `json:"gateway"`
	Classical string `json:"classical"`
	MLDSA     string `json:"mldsa"`
	Running   struct {
		Classical string `json:"classical"`
		MLDSA     string `json:"mldsa"`
	} `json:"running"`
	Certificates []webCertChoice `json:"certificates"`
}

// Classicals and MLDSAs are the certificates each list offers.
func (d *webCertData) Classicals() []webCertChoice { return d.choices(false) }
func (d *webCertData) MLDSAs() []webCertChoice     { return d.choices(true) }

func (d *webCertData) choices(mldsa bool) []webCertChoice {
	var out []webCertChoice
	for _, c := range d.Certificates {
		if c.MLDSA == mldsa {
			out = append(out, c)
		}
	}
	return out
}

// Warnings are those of the certificates chosen.
func (d *webCertData) Warnings() []string {
	var out []string
	for _, c := range d.Certificates {
		if c.Warning != "" && (c.Name == d.Classical || c.Name == d.MLDSA) {
			out = append(out, "Certificate "+c.Name+": "+c.Warning+".")
		}
	}
	return out
}

func (s *Server) webCertLoad(tok string, p *page, r *http.Request) *webCertData {
	d := &webCertData{}
	if status, err := s.API.Do("GET", "/api/v1/web-certificates", tok, nil, d); err != nil || status != http.StatusOK {
		p.Error = "The web certificates could not be read."
	}
	said, problems, notice := p.Error, p.Problems, p.Notice
	p.Tab = "web"
	s.loadSystem(tok, p, r)
	if said != "" || len(problems) > 0 {
		p.Error, p.Problems = said, problems
	}
	if notice != "" {
		p.Notice = notice
	}
	if p.System != nil {
		p.System.CertNotes = webCertNotes(d, p.System.FullName)
	}
	return d
}

func (s *Server) webCertPage(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	if r.URL.Query().Get("done") == "saved" {
		p.Notice = "The change is saved to the candidate configuration. It takes effect when you commit. The web server then starts again with the new certificates. It is possible that you must reload the page."
	}
	p.WebCerts = s.webCertLoad(tok, &p, r)
	s.render(w, http.StatusOK, "webcert.html", p)
}

func (s *Server) webCertPost(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.action(w, r, "Management", "mgmt-network")
	if !ok {
		return
	}
	in := map[string]any{"classical": strings.TrimSpace(r.PostFormValue("classical")), "mldsa": strings.TrimSpace(r.PostFormValue("mldsa"))}
	var ans configResult
	status, err := s.API.Do("PUT", "/api/v1/web-certificates", tok, in, &ans)
	if p.result(status, err, ans) {
		http.Redirect(w, r, "/management/web?done=saved", http.StatusSeeOther)
		return
	}
	d := s.webCertLoad(tok, &p, r)
	d.Classical, d.MLDSA = in["classical"].(string), in["mldsa"].(string)
	p.WebCerts = d
	s.render(w, http.StatusOK, "webcert.html", p)
}
