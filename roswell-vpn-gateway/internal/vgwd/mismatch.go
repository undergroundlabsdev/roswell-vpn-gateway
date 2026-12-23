// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/engine"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/trial"
)

// The configuration mismatch of SPEC §8.8 (D237).

// mismatchSaid is what the log was last told. Requests are handled one at
// a time.
var mismatchSaid bool

// peerUUID is the other member of the cluster, if there is one.
func (d *daemon) peerUUID() []string {
	if st, err := cluster.LoadState(d.lx.StateDir); err == nil && st.Peer != nil && st.Peer.UUID != "" {
		return []string{st.Peer.UUID}
	}
	return nil
}

// mismatchOf says whether a configuration belongs to another gateway.
func (d *daemon) mismatchOf(c *config.Config) *control.Mismatch {
	out := &control.Mismatch{UUID: c.Gateway(), Gateways: []control.MismatchGateway{}}
	out.Hostname, _ = os.Hostname()
	strangers, own := c.Strangers(d.peerUUID()...)
	list := func(l []string) []string {
		if l == nil {
			return []string{}
		}
		return l
	}
	for _, g := range strangers {
		out.Gateways = append(out.Gateways, control.MismatchGateway{UUID: g.UUID, Name: g.Name, Hostname: g.Hostname, Management: list(g.Management), Interfaces: list(g.Interfaces),
			TunnelInterfaces: list(g.TunnelInterfaces), VirtualRouters: list(g.VirtualRouters), VPNConnections: list(g.VPNConnections)})
	}
	out.Mismatch, out.Warning = len(strangers) > 0 && !own, len(strangers) > 0 && own
	// Said in the log when it begins and when it ends, not at every look.
	if out.Mismatch != mismatchSaid {
		mismatchSaid = out.Mismatch
		if out.Mismatch {
			log.Printf("configuration mismatch: the configuration holds %d gateway(s) that are not this one (%s) and nothing of this one; none of it is applied here", len(strangers), out.UUID)
		} else {
			log.Printf("configuration mismatch: none any more")
		}
	}
	return out
}

func (d *daemon) mismatch(req control.Request, st *localstate.State) control.Response {
	run, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	m := d.mismatchOf(run)
	if req.Sub == "" {
		return control.Response{OK: true, Mismatch: m}
	}
	if req.Sub != "take" {
		return fail("unknown mismatch operation %q", req.Sub)
	}
	// Re-association: everything of the chosen gateway becomes this one's,
	// as one commit.
	if !m.Mismatch {
		return fail("there is no configuration mismatch on this gateway")
	}
	chosen := false
	for _, g := range m.Gateways {
		chosen = chosen || g.UUID == req.Name
	}
	if !chosen {
		// The other member of the cluster is never among them (D68).
		return fail("%s is not a gateway of the configuration that this one can become", req.Name)
	}
	if d.store.Pending() {
		return fail("the candidate configuration has changes that are not committed. Commit or discard them first")
	}
	if p, _ := trial.Pending(d.lx.StateDir); p != nil {
		return fail("a commit is not confirmed yet. Confirm it first, or wait until the gateway undoes it")
	}
	next, err := run.TakeOver(req.Name)
	if err != nil {
		return fail("%v", err)
	}
	var problems []string
	for _, p := range next.ValidateAll() {
		problems = append(problems, p.String())
	}
	if len(problems) > 0 {
		return control.Response{Error: "the configuration of that gateway has problems in this release. Nothing changed", Problems: problems}
	}
	// It becomes the running configuration, as a commit does it (the one
	// before is kept as a revision), but it is not held back by labels
	// that are on no interface of this machine yet: on other hardware they
	// never are at this moment (SPEC §8.8). It is applied as soon as they
	// are, like the configuration of a bundle (D207).
	if err := d.store.Promote(next, time.Now(), "the configuration mismatch, resolved"); err != nil {
		return fail("%v", err)
	}
	log.Printf("configuration mismatch resolved: this gateway (%s) took over what belonged to gateway %s", m.UUID, req.Name)
	resp := control.Response{OK: true, Report: []string{"This gateway now has the values that gateway " + req.Name + " had before."}}
	if missing, err := engine.Dangling(d.ctx, d.lx, next, st); err == nil && len(missing) > 0 {
		resp.Report = append(resp.Report, "The gateway applies it when every label of the configuration is on an interface of this machine. Give the labels to interfaces under Network, Interfaces, Ethernet: "+strings.Join(missing, "; ")+".",
			"The gateway also applies the management settings of that gateway (host name, addresses, routes). If this machine must keep its own settings, change them first.")
		return resp
	}
	report, err := d.apply(next, st)
	resp.Report = append(resp.Report, report...)
	if err != nil {
		resp.Report = append(resp.Report, fmt.Sprintf("It could not be applied yet: %v", err))
	}
	return resp
}
