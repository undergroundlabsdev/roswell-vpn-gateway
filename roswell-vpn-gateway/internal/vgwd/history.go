// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"fmt"
	"strings"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/plain"
)

// committer is who a commit is noted as made by (D318): the admin the
// API server names, or the user of "vgw" on the gateway. vgwd answers
// only root and the API server, so the name is theirs to give.
func committer(req control.Request) string {
	switch {
	case req.By != "":
		return req.By
	case req.Root:
		return "root (vgw)"
	}
	return "unknown"
}

// takenBy is who a configuration from the other member is noted as made
// by: who made it running there, on that member.
func takenBy(stateDir, by string) string {
	peer := "the other member"
	if st, err := cluster.LoadState(stateDir); err == nil && st.Peer != nil && st.Peer.Name != "" {
		peer = st.Peer.Name
	}
	if by == "" {
		return peer
	}
	return by + ", on " + peer
}

// showHistory answers OpShow for the kept revisions: the list with the
// running configuration, or one revision's text as it is kept (the API
// server takes out the keys).
func (d *daemon) showHistory(req control.Request) control.Response {
	run, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	if req.Which == "revision" {
		b, err := d.store.RevisionText(req.Name)
		if err != nil {
			return fail("%v", err)
		}
		return control.Response{OK: true, Text: string(b), Gateway: run.Gateway(), GatewayName: run.GatewayName()}
	}
	var out []control.Revision
	for _, r := range d.store.History() {
		out = append(out, control.Revision{ID: r.ID, Number: r.Number, Since: r.Since, Until: r.Until, By: r.By})
	}
	m := d.store.Meta()
	return control.Response{OK: true, History: out, Running: &control.Revision{Number: m.Revision, Since: m.At, By: m.By},
		Pending: d.store.Pending(), Gateway: run.Gateway(), GatewayName: run.GatewayName()}
}

// opLoadRevision makes a kept revision the candidate (D318). Nothing is
// applied: it is reviewed and committed like any other change.
func (d *daemon) opLoadRevision(req control.Request, st *localstate.State) control.Response {
	if resp, old := d.outdated(req); old {
		return resp
	}
	if err := d.store.LoadRevision(req.Name, committer(req)); err != nil {
		return fail("%v", err)
	}
	return control.Response{OK: true, Pending: true, CandidateRevision: d.store.CandidateRevision()}
}

// auditLine is a line of the audit record (D319): who asked, and what.
func auditLine(req control.Request, what string) string {
	return "audit: " + plain.Line(committer(req)) + ": " + plain.Line(what)
}

// auditWhat names what an operation changes, for the audit record; ""
// for one that only reads, or that the audit record leaves out (the
// candidate's edits: a commit is recorded, and the history keeps what it
// committed).
func auditWhat(req control.Request) string {
	switch req.Op {
	case control.OpCommit, control.OpDiscard, control.OpFailoverRelease:
		return req.Op
	case control.OpConfirm:
		// The API server says at every login that one happened, for a
		// conversion that may wait (D305): that is no admin's act.
		if req.Sub == control.ConfirmConversion {
			return ""
		}
		return "confirm the commit"
	case control.OpLoadRevision:
		return "load revision " + req.Name + " into the candidate"
	case control.OpPKI:
		switch req.Sub {
		case control.PKIList, control.PKIShow, "":
			return ""
		}
		if req.CA != "" && (req.Sub == control.PKISign || req.Sub == control.PKIRevoke) {
			return fmt.Sprintf("pki %s %s, CA %s", req.Sub, req.Name, req.CA)
		}
		return fmt.Sprintf("pki %s %s", req.Sub, req.Name)
	case control.OpBundle:
		if strings.HasPrefix(req.Sub, "export") || strings.HasPrefix(req.Sub, "import") {
			return "gateway bundle " + strings.TrimSuffix(req.Sub, "-data")
		}
	case control.OpVLAN:
		return fmt.Sprintf("vlan %s %s %d", req.Sub, req.Device, req.VLAN)
	case control.OpLabel:
		if req.Sub == "" {
			if req.Device == "" {
				return "label " + req.Label + " cleared"
			}
			return "label " + req.Label + " given to " + req.Device
		}
	case control.OpBGPClear:
		return fmt.Sprintf("bgp reset %s %s %s", req.Name, req.Neighbor, req.Sub)
	case control.OpRestart:
		// D340: vgw restart ike, by an admin or the package's trigger.
		return "restart " + req.Sub + ": " + restartWhich(req.Name)
	}
	return ""
}

// auditOutcome says how it ended.
func auditOutcome(resp control.Response) string {
	switch {
	case resp.Error != "":
		msg := resp.Error
		if i := strings.IndexByte(msg, '\n'); i >= 0 {
			msg = msg[:i]
		}
		if len(msg) > 200 {
			msg = msg[:200] + "..."
		}
		return "failed: " + msg
	case len(resp.Problems) > 0:
		return fmt.Sprintf("refused: %d problem(s)", len(resp.Problems))
	}
	return "done"
}
