// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"roswell-vpn-gateway/internal/bundle"
	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/pkisync"
	"roswell-vpn-gateway/internal/trial"
)

// The gateway bundle (SPEC §8.10, D207): what this gateway is and has, in
// one file encrypted with a passphrase. Exported, it is a backup; imported
// on other hardware, that hardware becomes this gateway.

// bundleSeal gathers what the gateway is and has, and seals it with the
// passphrase.
func (d *daemon) bundleSeal(pass string) (sealed []byte, p bundle.Payload, bad *control.Response) {
	no := func(format string, a ...any) ([]byte, bundle.Payload, *control.Response) {
		r := fail(format, a...)
		return nil, p, &r
	}
	if err := bundle.CheckPassphrase(pass); err != nil {
		return no("%v", err)
	}
	id, err := identity.Load(d.lx.StateDir)
	if err != nil {
		return no("gateway identity: %v", err)
	}
	p = bundle.Payload{Made: time.Now().UTC().Format(time.RFC3339), Release: version, UUID: id.UUID}
	p.Hostname, _ = os.Hostname()
	if p.ClusterCACert, p.ClusterCAKey, err = identity.ExportCA(d.lx.StateDir); err != nil {
		return no("the ClusterCA: %v", err)
	}
	p.Config, _ = d.store.RunningText()
	p.ConfigRevision = d.store.Meta().Revision
	accounts, err := d.accounts.out(0, true)
	if err != nil {
		return no("the admin accounts could not be read: %v; try again in a few seconds", err)
	}
	p.Accounts, p.AccountKeys = accounts.Data, accounts.Keys
	// The pictures of the login page that the configuration names (D241).
	if run, rerr := d.store.Running(); rerr == nil {
		for _, hash := range run.LoginImages {
			if data, gerr := d.assets.Get(hash); gerr == nil {
				if p.Assets == nil {
					p.Assets = map[string][]byte{}
				}
				p.Assets[hash] = data
			}
		}
	}
	if _, p.PKI, err = d.pkiSync.Out(0); err != nil {
		return no("the certificates: %v", err)
	}
	sealed, err = bundle.Seal(p, pass)
	if err != nil {
		return no("%v", err)
	}
	return sealed, p, nil
}

// bundleExportData answers with the bundle itself, for the web interface
// to hand to the admin's browser (D236). Nothing is written on the gateway.
func (d *daemon) bundleExportData(pass string) control.Response {
	sealed, p, bad := d.bundleSeal(pass)
	if bad != nil {
		return *bad
	}
	log.Printf("gateway bundle made for download through the web interface, %d bytes", len(sealed))
	return control.Response{OK: true, Data: sealed, Text: p.Hostname, Report: []string{
		fmt.Sprintf("Gateway bundle of %s (%s), %d bytes.", p.Hostname, p.UUID, len(sealed)),
		fmt.Sprintf("It holds the configuration (revision %d), the admin accounts, %d files of certificates and keys, and the ClusterCA with its key.", p.ConfigRevision, len(p.PKI)),
	}}
}

// bundleExport writes the bundle to a new file that only root can read.
func (d *daemon) bundleExport(path, pass string) control.Response {
	if !filepath.IsAbs(path) {
		return fail("give the file with its whole path, such as /root/gateway.bundle")
	}
	sealed, p, bad := d.bundleSeal(pass)
	if bad != nil {
		return *bad
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fail("%s is there already; give the name of a new file", path)
		}
		return fail("%v", err)
	}
	if _, err := f.Write(sealed); err != nil {
		f.Close()
		os.Remove(path)
		return fail("%v", err)
	}
	if err := f.Close(); err != nil {
		return fail("%v", err)
	}
	log.Printf("gateway bundle written to %s", path)
	return control.Response{OK: true, Report: []string{
		fmt.Sprintf("Gateway bundle of %s (%s) written to %s, %d bytes.", p.Hostname, p.UUID, path, len(sealed)),
		fmt.Sprintf("It holds the configuration (revision %d), the admin accounts, %d files of certificates and keys, and the ClusterCA with its key.", p.ConfigRevision, len(p.PKI)),
		"It is encrypted with the passphrase. Without the passphrase it cannot be read; keep both, apart.",
	}}
}

// bundleShow opens a bundle and says what it holds, and changes nothing.
func (d *daemon) bundleShow(path, pass string) control.Response {
	if !filepath.IsAbs(path) {
		return fail("give the file with its whole path")
	}
	if info, err := os.Stat(path); err != nil {
		return fail("%v", err)
	} else if info.Size() > bundle.MaxSize {
		return fail("%s is too large to be a gateway bundle", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fail("%v", err)
	}
	return d.bundleShowData(data, pass)
}

// bundleShowData says what a bundle holds.
func (d *daemon) bundleShowData(data []byte, pass string) control.Response {
	if len(data) > bundle.MaxSize {
		return fail("too large to be a gateway bundle")
	}
	p, err := bundle.Open(data, pass)
	if err != nil {
		return fail("%v", err)
	}
	host, _ := os.Hostname()
	report := []string{fmt.Sprintf("Gateway bundle of %s (%s), made %s by release %s.", p.Hostname, p.UUID, p.Made, p.Release)}
	if c, err := config.ParseFor(p.Config, p.UUID, host); err != nil {
		report = append(report, fmt.Sprintf("Configuration: revision %d, not read by this release: %v", p.ConfigRevision, err))
	} else {
		report = append(report, fmt.Sprintf("Configuration: revision %d, with %d interfaces, %d Tunnel Interfaces, %d Virtual Routers and %d VPN Connections.",
			p.ConfigRevision, len(c.Interfaces), len(c.TunnelInterfaces), len(c.VirtualRouters), len(c.VPNConnections)))
	}
	report = append(report, fmt.Sprintf("Certificates and keys: %d files. Admin accounts and the ClusterCA with its key: included.", len(p.PKI)))
	if id, err := identity.Load(d.lx.StateDir); err == nil && id.UUID == p.UUID {
		report = append(report, "It is a bundle of this gateway.")
	} else {
		report = append(report, "It is a bundle of another gateway: importing it makes this machine that gateway.")
	}
	return control.Response{OK: true, Report: report}
}

// bundleImport makes this machine the gateway of a bundle. Everything in
// the bundle is checked before anything is changed; then the accounts,
// the certificates, the identity and the configuration are replaced, and
// vgwd starts again as that gateway.
func (d *daemon) bundleImport(path, pass string) control.Response {
	if !filepath.IsAbs(path) {
		return fail("give the file with its whole path")
	}
	info, err := os.Stat(path)
	if err != nil {
		return fail("%v", err)
	}
	if info.Size() > bundle.MaxSize {
		return fail("%s is too large to be a gateway bundle", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fail("%v", err)
	}
	return d.bundleImportData(data, pass, path)
}

// bundleImportData makes this machine the gateway of a bundle. from says
// where the bundle came from, for the log.
func (d *daemon) bundleImportData(data []byte, pass, from string) control.Response {
	if len(data) > bundle.MaxSize {
		return fail("too large to be a gateway bundle")
	}
	if d.cluster.clustered() {
		return fail("this gateway is a member of a cluster; a bundle is imported on a gateway by itself. Leave the cluster first")
	}
	if st, err := cluster.LoadState(d.lx.StateDir); err == nil && st.Mode != cluster.ModeDisabled && st.Mode != "" {
		return fail("a cluster is being formed on this gateway; a bundle is imported on a gateway by itself")
	}
	if m, _ := trial.Pending(d.lx.StateDir); m != nil {
		return fail("a commit waits to be confirmed; confirm it first, or wait until it is undone")
	}
	p, err := bundle.Open(data, pass)
	if err != nil {
		return fail("%v", err)
	}
	// Checked whole before anything is changed.
	host, _ := os.Hostname()
	if len(p.Config) > 0 {
		c, err := config.ParseFor(p.Config, p.UUID, host)
		if err != nil {
			return fail("the bundle's configuration is not read by this release: %v", err)
		}
		if ps := c.Validate(); len(ps) > 0 {
			var list []string
			for _, problem := range ps {
				list = append(list, problem.String())
			}
			return control.Response{Error: "the bundle's configuration has problems in this release; nothing was changed", Problems: list}
		}
	}
	if err := pkisync.Check(p.PKI); err != nil {
		return fail("the bundle's certificates: %v", err)
	}
	have := d.accounts.state(true)
	if have == nil {
		return fail("the web service on this gateway does not answer, so the admin accounts cannot be replaced; try again in a few seconds")
	}
	pki, err := d.pkiSync.State()
	if err != nil {
		return fail("the certificates of this gateway: %v", err)
	}
	// The accounts first: they are the part most likely to be refused, and
	// nothing else has changed yet if they are.
	if _, err := d.accounts.take(cluster.AccountsBundle{Revision: have.Revision + 1, Force: true, Data: p.Accounts, WithKeys: true, Keys: p.AccountKeys}); err != nil {
		return fail("the bundle's admin accounts were not taken, and nothing was changed: %v", err)
	}
	report := []string{fmt.Sprintf("Gateway bundle of %s (%s), made %s by release %s.", p.Hostname, p.UUID, p.Made, p.Release),
		"The admin accounts are those of the bundle: log in with one of them."}
	if p.AccountKeys == nil {
		report = append(report, "The bundle is from a release that kept no SSH keys: add the superusers' keys on the Accounts page, or SSH lets none of them in.")
	}
	if err := d.pkiSync.Take(p.PKI, pki.Revision+1); err != nil {
		return control.Response{Error: fmt.Sprintf("the accounts were replaced, but the certificates were not: %v", err), Report: report}
	}
	report = append(report, fmt.Sprintf("%d files of certificates and keys replaced; those before are kept once in pki.before.", len(p.PKI)))
	// The pictures of the login page; one that is not taken only means the
	// product's own is shown.
	for hash, data := range p.Assets {
		if err := d.assets.Take(hash, data); err != nil {
			report = append(report, fmt.Sprintf("A picture of the login page was not taken: %v", err))
		}
	}
	if err := identity.TakeOver(d.lx.StateDir, p.UUID, p.ClusterCACert, p.ClusterCAKey, time.Now()); err != nil {
		return control.Response{Error: fmt.Sprintf("the accounts and certificates were replaced, but the identity was not: %v", err), Report: report}
	}
	report = append(report, "This machine is now gateway "+p.UUID+", with a new gateway certificate from the bundle's ClusterCA.")
	if len(p.Config) > 0 {
		d.store.SetGateway(p.UUID, host)
		rev := p.ConfigRevision
		if own := d.store.Meta().Revision; rev <= own {
			rev = own + 1
		}
		if err := d.store.Take(p.Config, rev, time.Now(), "a gateway bundle"); err != nil {
			return control.Response{Error: fmt.Sprintf("the identity was taken over, but the configuration was not stored: %v", err), Report: report}
		}
		report = append(report, fmt.Sprintf("The configuration is that of the bundle (revision %d); the one before is kept as a revision.", rev))
	}
	report = append(report,
		"The gateway service restarts now and applies the configuration. Labels that are on no interface of this machine are given to its interfaces under Network, Interfaces, Ethernet; then commit.",
		"The gateway the bundle was made on must not run beside this one: retire it or reset it.")
	log.Printf("gateway bundle %s imported: this machine is now gateway %s; restarting", from, p.UUID)
	// Started again by the service manager, as the gateway of the bundle.
	go func() {
		time.Sleep(1500 * time.Millisecond)
		os.Exit(1)
	}()
	return control.Response{OK: true, Report: report}
}
