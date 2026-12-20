// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"bytes"
	"crypto"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/pki"
)

// trustPartner makes the VPN Connection of crlDaemon accept its peer by a
// trusted CA of somebody else's, partner, and returns that CA's key.
func trustPartner(t *testing.T, d *daemon, at time.Time) crypto.Signer {
	t.Helper()
	ca, key, err := pki.NewRootCA(pki.CAOptions{Subject: pki.Subject{CN: "Partner"}, KeyType: pki.ECDSAP384, Validity: 3650 * day, PathLen: -1}, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.pki.ImportAnchor("partner", pki.CertPEM(ca)); err != nil {
		t.Fatal(err)
	}
	c, err := config.Parse([]byte(strings.Replace(crlCfg, "ca: site-ca", "ca: partner", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if err := d.store.Promote(c, at, "test"); err != nil {
		t.Fatal(err)
	}
	st, err := localstate.Load(d.lx.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.apply(c, st); err != nil {
		t.Fatal(err)
	}
	return key
}

// An imported revocation list reaches the IKE daemons at once, as one the
// gateway signs itself does: the web interface says that the certificates
// on it are refused from then on (D359).
func TestAnImportedCRLReachesTheIKEDaemon(t *testing.T) {
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	key := trustPartner(t, d, at)
	// A list that revokes the serial 99, as the partner's administrator
	// would send it.
	sn, _ := d.pki.Load()
	crl, err := pki.CRL(sn.Anchor("partner").Cert, key, []pki.Revoked{{Serial: big.NewInt(99), At: at}}, 1000, at, at.Add(day))
	if err != nil {
		t.Fatal(err)
	}
	n := len(f.Log)
	if r := d.handlePKI(control.Request{Op: control.OpPKI, Sub: control.PKIImportCRL, Name: "partner", PEM: string(crl)}); !r.OK {
		t.Fatalf("%+v", r)
	}
	stored, _ := os.ReadFile(filepath.Join(d.pki.SwanctlDir, "x509crl", "partner.crl"))
	if len(stored) == 0 || !bytes.Equal(f.IKECredData["x509crl/partner.crl"], stored) {
		t.Error("the IKE daemon was not given the imported list")
	}
	if rs := ikeRestarts(f, n); len(rs) != 0 {
		t.Errorf("IKE daemon restarted: %v", rs)
	}
}
