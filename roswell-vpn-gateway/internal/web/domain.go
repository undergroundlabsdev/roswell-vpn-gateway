// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/http"
	"strings"
)

// The gateway's domain name on Management, Host Name and DNS (D376).

// fullName returns the domain name field, the domain set or else the one
// the system has now, and the full name that it makes with the host name,
// also the one set or else the system's. No domain set leaves the
// system's: the page shows it, so that a save with no change keeps it.
func fullName(c systemSet, d *systemData) (domain, full string) {
	switch {
	case c.Domain != "":
		domain = c.Domain
	case !c.NoDomain && d.Now != nil:
		domain = d.Now.Domain
	}
	full = c.Hostname
	if full == "" && d.Now != nil {
		full = d.Now.Hostname
	}
	if full != "" && domain != "" {
		full += "." + domain
	}
	return domain, full
}

// domainField puts the domain name field into the request of the names
// part. A typed domain is sent. A field that the admin cleared sends "no
// domain". A field that was empty and stays empty sends nothing: the
// domain then stays as it is.
func domainField(body map[string]any, typed, shown string) {
	switch {
	case typed != "":
		body["domain"] = typed
	case shown != "":
		body["no_domain"] = true
	}
}

// certNotes reads the web certificates of the gateway the page is for and
// notes each one of the PKI that does not contain the full name.
func (s *Server) certNotes(tok string, p *page) {
	if p.System == nil || !strings.Contains(p.System.FullName, ".") {
		return
	}
	d := &webCertData{}
	if status, err := s.API.Do("GET", "/api/v1/web-certificates", tok, nil, d); err != nil || status != http.StatusOK {
		return
	}
	p.System.CertNotes = webCertNotes(d, p.System.FullName)
}

// webCertNotes says, for each certificate chosen for the web interface,
// if it does not contain the full name. The gateway's own certificate is
// made again with the new name (D355), so it gets no note. The gateway
// does not change a certificate of the PKI: the admin gets a new one.
func webCertNotes(d *webCertData, full string) []string {
	if !strings.Contains(full, ".") {
		return nil
	}
	var out []string
	for _, chosen := range []string{d.Classical, d.MLDSA} {
		if chosen == "" {
			continue
		}
		for _, c := range d.Certificates {
			if c.Name == chosen && !namesHost(c.Names, full) {
				out = append(out, "The web certificate "+c.Name+" does not contain the full name "+full+
					". A browser that connects to "+full+" shows a certificate error. To correct this, get a certificate with this name from your CA. Add it on Certificates. Then select it on the Web Certificate tab.")
			}
		}
	}
	return out
}

// namesHost reports whether one of the names of a certificate is the
// full name, or a wildcard for its first part.
func namesHost(names []string, full string) bool {
	full = strings.ToLower(full)
	_, rest, _ := strings.Cut(full, ".")
	for _, n := range names {
		n = strings.ToLower(n)
		if n == full || strings.HasPrefix(n, "*.") && n[2:] == rest {
			return true
		}
	}
	return false
}
