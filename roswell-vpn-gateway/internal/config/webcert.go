// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package config

import (
	"roswell-vpn-gateway/internal/model"
)

// WebCertificates are the certificates of the web interface (D346), each
// gateway's own, from the PKI by name. Browsers that offer ML-DSA in TLS
// 1.3 get the ML-DSA one; every other browser gets the classical one, so
// none is ever locked out.
type WebCertificates struct {
	// Classical is a certificate with an ECDSA or RSA key and its private
	// key. Empty: the gateway's own, made at install (self-signed).
	Classical string `yaml:"classical,omitempty"`
	// MLDSA is a certificate with an ML-DSA key and its private key, served
	// only to browsers that offer ML-DSA. Empty: none.
	MLDSA string `yaml:"mldsa,omitempty"`
}

// Empty reports whether nothing is chosen: the gateway's own certificate,
// and no ML-DSA one.
func (w *WebCertificates) Empty() bool { return w == nil || w.Classical == "" && w.MLDSA == "" }

// Names are the certificates chosen, the classical first.
func (w *WebCertificates) Names() []string {
	var out []string
	if w == nil {
		return nil
	}
	for _, n := range []string{w.Classical, w.MLDSA} {
		if n != "" {
			out = append(out, n)
		}
	}
	return out
}

// validateWeb checks the names; whether the PKI has them, with their keys,
// and of the right kind is vgwd's check, which holds the PKI.
func (c *Config) validateWeb(ps *problems) {
	if c.Web.Empty() {
		return
	}
	const where = "Web certificates"
	for _, n := range []struct{ what, name string }{{"the classical certificate", c.Web.Classical}, {"the ML-DSA certificate", c.Web.MLDSA}} {
		if n.name == "" {
			continue
		}
		if msg := model.CheckName(n.name); msg != "" {
			ps.add(where, "%s %q is not the name of a certificate: a name %s", n.what, n.name, msg)
		}
	}
	if c.Web.Classical != "" && c.Web.Classical == c.Web.MLDSA {
		ps.add(where, "%q is selected two times. The classical certificate has an ECDSA or RSA key. The ML-DSA certificate has an ML-DSA key", c.Web.Classical)
	}
}

// WebUsers names the gateways, of every gateway in the file, whose web
// interface uses a certificate of the PKI, each with which of its two.
func (c *Config) WebUsers(name string) []string {
	var out []string
	for i, view := range c.EveryView() {
		w := view.Web
		if w.Empty() {
			continue
		}
		who := "the web interface"
		if i > 0 && view.gatewayName != "" {
			who += " of " + view.gatewayName
		}
		switch name {
		case w.Classical:
			out = append(out, who+" (classical)")
		case w.MLDSA:
			out = append(out, who+" (ML-DSA)")
		}
	}
	return out
}

// WebOfEvery gives the web certificates of every gateway in the file, by
// the gateway's name (this gateway's under its own), for the lists that
// show which certificate serves which web interface.
func (c *Config) WebOfEvery() map[string]WebCertificates {
	out := map[string]WebCertificates{}
	for _, view := range c.EveryView() {
		if !view.Web.Empty() {
			out[view.gatewayName] = *view.Web
		}
	}
	return out
}
