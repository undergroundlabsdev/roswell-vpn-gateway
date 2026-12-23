// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"net/http"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// Troubleshooting through the API (D261): POST /api/v1/troubleshooting/<tool>
// with the tool's values as the body. The tools run on the gateway that
// answers.
//
// Who may: the logs (ike-log, audit-log, system-log) and the choices, every
// role; the tables (neighbors, counters, route) every role that sees the
// status; the tools that send or record packets (ping, traceroute,
// capture and its file) the operator and above; a capture on a management
// interface superusers alone (D363).

// diagAct are the tools that send packets or record them.
var diagAct = map[string]bool{control.DiagPing: true, control.DiagTraceroute: true, control.DiagCapture: true,
	control.DiagCaptureLast: true, control.DiagCaptureFile: true, control.DiagCaptureDelete: true}

var diagRead = map[string]bool{control.DiagNeighbors: true, control.DiagCounters: true, control.DiagRoute: true}

// diagLogs are the logs, and what to pick them by, which every role may
// read: the auditor's work is the logs (D319).
var diagLogs = map[string]bool{control.DiagChoices: true, control.DiagIKELog: true, control.DiagAuditLog: true, control.DiagSystemLog: true}

func (s *Server) diagPost(w http.ResponseWriter, r *http.Request, sess *session) {
	tool := r.PathValue("tool")
	switch {
	case diagAct[tool]:
		if !s.need(w, sess, canOperate) {
			return
		}
	case diagRead[tool]:
		if !s.need(w, sess, canRead) {
			return
		}
	case diagLogs[tool]:
	default:
		fail(w, http.StatusNotFound, "not_found", "there is no troubleshooting tool "+tool)
		return
	}
	var in control.DiagRequest
	if !read(w, r, &in) {
		return
	}
	in.Tool, in.Superuser = tool, isSuper(sess.role)
	// The gateway the tool runs on says so too; a member of a cluster that
	// runs a release before 1.12 does not (D363).
	const forSupers = "only a superuser can do a packet capture on a management interface, because it contains the logins of other admins"
	if tool == control.DiagCapture && !in.Superuser && config.ManagementLabel(in.Interface) {
		fail(w, http.StatusForbidden, "forbidden", forSupers)
		return
	}
	if diagAct[tool] && tool != control.DiagCaptureLast {
		audit(sess.name, sess.from, "troubleshooting: %s", tool)
	}
	// In a cluster the session's Gateway choice decides where the tool
	// runs (D264), as it decides whose status is shown.
	req := control.Request{Op: control.OpDiag, Diag: &in}
	if ov, err := s.Backend(control.Request{Op: control.OpOverview}); err == nil && ov.Overview != nil && s.editing(sess, ov.Overview.Members) != nil {
		req.Which = control.WhichPeer
	}
	resp, err := s.Backend(req)
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		fail(w, http.StatusConflict, "refused", resp.Error)
	case resp.Diag == nil:
		fail(w, http.StatusBadGateway, "backend", "there is no answer from the tool")
	default:
		if c := resp.Diag.Capture; c != nil && !in.Superuser && (c.Management || config.ManagementLabel(c.Interface)) {
			if tool == control.DiagCaptureLast {
				reply(w, http.StatusOK, map[string]any{"result": control.Diag{}})
				return
			}
			fail(w, http.StatusForbidden, "forbidden", forSupers)
			return
		}
		out := map[string]any{"result": resp.Diag}
		if tool == control.DiagCaptureFile {
			out["file"] = resp.Data
		}
		reply(w, http.StatusOK, out)
	}
}
