// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"
	"strings"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// The web interface's certificates through the API (D346): each gateway's
// own, in its section of the candidate; in a cluster the session's
// Gateway choice says whose. Empty classical: the gateway's own
// certificate, made at install; empty ML-DSA: none.

// WebCertChoice is one certificate of the PKI that may serve the web
// interface.
type WebCertChoice struct {
	Name     string   `json:"name"`
	Subject  string   `json:"subject"`
	KeyType  string   `json:"key_type"`
	NotAfter string   `json:"not_after"`
	Names    []string `json:"names"`
	// MLDSA: it has an ML-DSA key, so it is the ML-DSA certificate's
	// choice; the others the classical one's.
	MLDSA bool `json:"mldsa"`
	// Warning: a CA on ECDSA P-256 above it.
	Warning string `json:"warning,omitempty"`
}

// WebCerts is the choice and what may be chosen.
type WebCerts struct {
	Gateway   string `json:"gateway"`
	Classical string `json:"classical"`
	MLDSA     string `json:"mldsa"`
	// Running is the choice that runs now.
	Running      config.WebCertificates `json:"running"`
	Certificates []WebCertChoice        `json:"certificates"`
}

func (s *Server) webCertsGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	out := WebCerts{Gateway: c.GatewayName(), Certificates: []WebCertChoice{}}
	if c.Web != nil {
		out.Classical, out.MLDSA = c.Web.Classical, c.Web.MLDSA
	}
	if run.Web != nil {
		out.Running = *run.Web
	}
	if resp, err := s.Backend(control.Request{Op: control.OpPKI, Sub: control.PKIList}); err == nil && resp != nil {
		for _, it := range resp.PKI {
			if it.Kind != control.PKIKindCert {
				continue
			}
			names := it.Names
			if names == nil {
				names = []string{}
			}
			out.Certificates = append(out.Certificates, WebCertChoice{Name: it.Name, Subject: it.Subject, KeyType: it.KeyType, NotAfter: it.NotAfter,
				Names: names, MLDSA: strings.HasPrefix(it.KeyType, "ML-DSA"), Warning: it.WebWarning})
		}
	}
	reply(w, http.StatusOK, out)
}

func (s *Server) webCertsPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in struct {
		Classical string `json:"classical"`
		MLDSA     string `json:"mldsa"`
	}
	if !read(w, r, &in) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	c.Web = &config.WebCertificates{Classical: strings.TrimSpace(in.Classical), MLDSA: strings.TrimSpace(in.MLDSA)}
	if c.Web.Empty() {
		c.Web = nil
	}
	s.store(w, r, sess, c)
}
