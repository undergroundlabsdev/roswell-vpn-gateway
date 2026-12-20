// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"errors"
	"fmt"
	"log"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/pkistore"
)

// The CRLs of the gateway's own CAs are signed again before they expire
// (D342): with the same revoked certificates, the next CRL number and new
// dates. In a cluster the PKI is one, and a member that changes it while
// the other changes it too makes a conflict for an admin to settle; so one
// member signs, and the other takes the result as it takes any change of
// the PKI.
const (
	// crlFirstLook and crlEvery: when vgwd looks for CRLs to sign; the
	// first look waits for the cluster channel's first visits.
	crlFirstLook = 2 * time.Minute
	crlEvery     = time.Hour
	// crlFresh is how recent the last visit to the other member must be
	// for the two to count as holding the same PKI.
	crlFresh = 2 * time.Minute
	// With the other member not answering for crlAway, either member signs
	// a CRL that has less than crlTakeover left.
	crlAway     = time.Hour
	crlTakeover = 14 * 24 * time.Hour
)

// crlView is what decides whether this member signs the CRLs now.
type crlView struct {
	clustered bool
	me, peer  string // the two members' UUIDs
	// inStep: the last visit, crlFresh ago at most, found the same PKI on
	// both members, and this member has not changed its own since.
	inStep bool
	// away is how long the other member has not answered; 0 while it does.
	away time.Duration
}

// crlTurn returns how close to its next update a CRL of the gateway's CAs
// must be for this member to sign it again now; 0 means not now.
//
// A gateway by itself signs at pkistore.CRLRenewBefore. In a cluster the
// member with the lower UUID signs then, and only while both hold the same
// PKI: its change is then the only one, and the other member takes it at
// the next visit. When the other member has not answered for crlAway,
// either signs, but later (crlTakeover): a member that is gone for good
// must not leave the CRLs to expire. Only when the two are apart for that
// long, both alive, and both sign, does an admin choose which PKI stays.
func crlTurn(v crlView) time.Duration {
	switch {
	case !v.clustered:
		return pkistore.CRLRenewBefore
	case v.inStep && v.me != "" && v.me < v.peer:
		return pkistore.CRLRenewBefore
	case v.away >= crlAway:
		return crlTakeover
	}
	return 0
}

// crlView reads what crlTurn needs: whether this gateway is a member of a
// cluster, and how the other member was last seen.
func (c *clusterCtl) crlView(now time.Time) crlView {
	st, err := cluster.LoadState(c.d.lx.StateDir)
	if err != nil {
		// Not known: as a member that is not in step.
		return crlView{clustered: true}
	}
	// A gateway that waits for a member to join, or that joins, has no
	// other member to keep in step with yet; one that joins takes the
	// other's PKI whole.
	if st.Mode != cluster.ModeClustered || st.Peer == nil {
		return crlView{}
	}
	v := crlView{clustered: true, peer: st.Peer.UUID}
	if id, err := identity.Load(c.d.lx.StateDir); err == nil {
		v.me = id.UUID
	}
	c.mu.Lock()
	seen, lastOK, started := c.seen, c.lastOK, c.started
	c.mu.Unlock()
	fresh := seen.ok && !lastOK.IsZero() && now.Sub(lastOK) <= crlFresh
	if fresh {
		m, err := c.d.pkiSync.State()
		v.inStep = err == nil && seen.sync.PKIAction == cluster.ActNone && m.Hash == m.Synced && !m.Adopt
		return v
	}
	since := lastOK
	if since.IsZero() {
		since = started
	}
	if !since.IsZero() {
		v.away = now.Sub(since)
	}
	return v
}

func (d *daemon) crlView(now time.Time) crlView {
	if d.cluster == nil {
		return crlView{}
	}
	return d.cluster.crlView(now)
}

// renewCRLs signs again, with d.mu held, the CRLs of the gateway's CAs
// that have less than before left, and loads the IKE daemons that use
// them again, without restarting them. It returns the CAs whose CRL it
// signed.
func (d *daemon) renewCRLs(now time.Time, before time.Duration) ([]string, error) {
	if before <= 0 {
		return nil, nil
	}
	sn, err := d.pki.Load()
	if err != nil {
		return nil, err
	}
	var done []string
	var errs []error
	for _, name := range sn.CRLsDue(now, before) {
		eff, err := d.pki.GenerateCRL(name)
		if err != nil {
			errs = append(errs, fmt.Errorf("CA %s: %w", name, err))
			continue
		}
		done = append(done, name)
		for _, e := range eff {
			if crl, err := pki.ParseCRL(e.Data); e.Kind == "crl" && err == nil {
				log.Printf("PKI: the revocation list of CA %s was signed again: number %s, %d certificate(s) revoked, valid until %s",
					name, crl.Number, len(crl.RevokedCertificateEntries), crl.NextUpdate.Format("2006-01-02"))
			}
		}
	}
	if len(done) > 0 {
		if err := d.reloadCreds(); err != nil {
			errs = append(errs, fmt.Errorf("the revocation lists were signed again, but %w", err))
		}
	}
	return done, errors.Join(errs...)
}

// crlRound is one look at the CRLs: those that are due and this member's
// to sign are signed, and the other member of a cluster is visited at once.
func (d *daemon) crlRound(now time.Time) []string {
	d.mu.Lock()
	done, err := d.renewCRLs(now, crlTurn(d.crlView(now)))
	d.mu.Unlock()
	if err != nil {
		log.Printf("PKI: %v", err)
	}
	if len(done) > 0 && d.cluster != nil && d.cluster.clustered() {
		d.cluster.nudge()
	}
	return done
}

// watchCRLs runs crlRound shortly after the start, then every crlEvery.
func (d *daemon) watchCRLs() {
	wait := crlFirstLook
	for {
		select {
		case <-d.ctx.Done():
			return
		case <-time.After(wait):
		}
		wait = crlEvery
		d.crlRound(time.Now())
	}
}
