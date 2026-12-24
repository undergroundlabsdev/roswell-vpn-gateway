// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/pki"
)

// What an admin may do elsewhere but not where it leads to a superuser's
// rights (D363). The API server says the role of who asks; root, with
// "vgw", may everything.

func superuser(req control.Request) bool { return req.Root || req.Role == "superuser" }

// superusersLabel says why whoever asks may not give or clear the label of a
// management interface, or "": while RADIUS or TACACS+ is asked about
// admins, the network such an interface is in decides which host a login is
// sent to, as its address and routes do (D361).
func (d *daemon) superusersLabel(req control.Request) string {
	if superuser(req) || !config.ManagementLabel(req.Label) {
		return ""
	}
	for _, get := range []func() (*config.Config, error){d.store.Running, d.store.Candidate} {
		c, err := get()
		if err != nil {
			return "the gateway could not read if it asks RADIUS or TACACS+ about admins: " + err.Error()
		}
		if c.AsksByMD5() {
			return "when RADIUS or TACACS+ authentication is enabled, only a superuser can give or clear the label of a management interface. This label decides where the gateway sends the logins of the admins"
		}
	}
	return ""
}

// superusersName says why whoever asks may not have a CA of the gateway sign
// a certificate for these names, or "". Superusers' browsers may trust that
// CA, for the web interface's own certificate: with one for a name or an
// address of the web interface, an admin could take its place and get the
// superusers' logins.
func (d *daemon) superusersName(req control.Request) string {
	if superuser(req) {
		return ""
	}
	names := append([]string(nil), req.SANs...)
	if len(names) == 0 && req.PEM != "" {
		if csr, err := pki.ParseCSR([]byte(req.PEM)); err == nil {
			names = append(append(names, csr.DNSNames...), ipStrings(csr.IPAddresses)...)
		}
	}
	if len(names) == 0 {
		return ""
	}
	own, err := d.webAnswersTo()
	if err != nil {
		return "the gateway could not read the names that the web interface answers to: " + err.Error()
	}
	for _, n := range names {
		for _, o := range own {
			if covers(n, o) {
				return fmt.Sprintf("the web interface of this gateway, or of the other member of the cluster, answers to %s. Only a superuser can sign or issue a certificate for %s", o, strings.TrimSpace(n))
			}
		}
	}
	return ""
}

// webAnswersTo are the names and addresses that a browser may reach a web
// interface of this gateway or of the cluster by.
func (d *daemon) webAnswersTo() ([]string, error) {
	var out []string
	host := d.webHost()
	out = append(out, host.Name, host.FQDN)
	for _, a := range host.Addrs {
		out = append(out, a.String())
	}
	// What its certificate says, also before it is made again.
	if web, err := identity.WebCert(d.lx.StateDir); err == nil {
		out = append(append(out, web.DNSNames...), ipStrings(web.IPAddresses)...)
	}
	if st, err := cluster.LoadState(d.lx.StateDir); err == nil && st.Peer != nil {
		out = append(append(out, st.Peer.Name), st.Peer.Addresses...)
	}
	if d.store == nil {
		return out, nil
	}
	sn, err := d.pki.Load()
	if err != nil {
		return nil, err
	}
	for _, get := range []func() (*config.Config, error){d.store.Running, d.store.Candidate} {
		c, err := get()
		if err != nil {
			return nil, err
		}
		for _, view := range c.EveryView() {
			names := []string{view.GatewayName()}
			if s := view.System; s != nil {
				names = append(names, s.Hostname)
				addrs := append([]string(nil), s.Addresses...)
				for _, p := range s.Ports {
					addrs = append(addrs, p.Addresses...)
				}
				for _, a := range addrs {
					if p, err := netip.ParsePrefix(a); err == nil {
						out = append(out, p.Addr().String())
					}
				}
				for _, n := range names {
					for _, dom := range s.DNSSearch {
						if n != "" && !strings.Contains(n, ".") {
							out = append(out, n+"."+dom)
						}
					}
				}
				// The domain set (D376) makes a full name with the host
				// name, also with this machine's, before a commit gives it
				// to /etc/hosts.
				for _, n := range append(names, host.Name) {
					if n != "" && s.Domain != "" && !strings.Contains(n, ".") {
						out = append(out, n+"."+s.Domain)
					}
				}
			}
			out = append(out, names...)
		}
		for _, w := range c.WebOfEvery() {
			for _, n := range []string{w.Classical, w.MLDSA} {
				if cert := sn.Cert(n); n != "" && cert != nil && cert.Cert != nil {
					out = append(append(out, cert.Cert.DNSNames...), ipStrings(cert.Cert.IPAddresses)...)
				}
			}
		}
	}
	return out, nil
}

// covers reports whether a certificate for the name is taken for the own
// name or address: the same one, or a wildcard above it.
func covers(name, own string) bool {
	clean := func(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }
	name, own = clean(name), clean(own)
	if name == "" || own == "" {
		return false
	}
	if a := net.ParseIP(name); a != nil {
		return a.Equal(net.ParseIP(own))
	}
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		_, parent, has := strings.Cut(own, ".")
		return has && parent == rest
	}
	return name == own
}
