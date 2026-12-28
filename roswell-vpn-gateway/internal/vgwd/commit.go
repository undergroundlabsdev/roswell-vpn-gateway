// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"fmt"
	"log"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/confirm"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/localzone"
	"roswell-vpn-gateway/internal/trial"
)

// commit puts the candidate in force. A commit that could lock every admin
// out stays on trial until it is confirmed (package trial).
func (d *daemon) commit(st *localstate.State, req control.Request) control.Response {
	if m, err := trial.Pending(d.lx.StateDir); m != nil || err != nil {
		return fail("the last commit is not confirmed yet. Confirm it first, or wait until the gateway undoes it")
	}
	if d.store.Stale() {
		return fail("the other member of the cluster committed after this candidate was started. If you commit this candidate, that change will be undone. Discard the candidate and make your change again")
	}
	old, err := d.store.Running()
	if err != nil {
		return fail("%v", err)
	}
	c, err := d.store.Candidate()
	if err != nil {
		return fail("%v", err)
	}
	ps := append(d.check(c, st), rootsProblems(req, c)...)
	if !req.Root {
		ps = append(ps, d.cluster.refusedThere(c)...)
	}
	if len(ps) > 0 {
		return control.Response{Error: "the candidate configuration has problems. Nothing changed", Problems: ps}
	}
	// Nobody to ask about algorithms while no IKE daemon runs: asked
	// again once this commit has started one.
	_, algsKnown := d.checkAlgorithms(c)
	// On trial from before the first change: if vgwd stops half way,
	// the next start returns to the configuration before this commit.
	onTrial := trial.Needed(old, c)
	if onTrial {
		prev, err := old.Marshal()
		if err != nil {
			return fail("%v", err)
		}
		now := time.Now()
		if err := trial.Arm(d.lx.StateDir, trial.Marker{Deadline: now.Add(trial.Timeout), Since: now.Add(trial.Timeout), Previous: string(prev)}); err != nil {
			return fail("the commit must have a confirmation, but the gateway could not prepare it: %v. Nothing changed", err)
		}
	}
	report, err := d.apply(c, st)
	if err != nil {
		_ = trial.Clear(d.lx.StateDir)
		// Back to the configuration that was running.
		msg := fmt.Sprintf("commit failed: %v", err)
		if old, rerr := d.store.Running(); rerr == nil {
			if _, rerr := d.apply(old, st); rerr != nil {
				msg += fmt.Sprintf(". The return to the running configuration also failed: %v", rerr)
			} else {
				msg += ". The running configuration was applied again"
			}
		}
		return control.Response{Error: msg, Report: report}
	}
	if err := d.store.Promote(c, time.Now(), committer(req)); err != nil {
		return control.Response{Error: fmt.Sprintf("the configuration was applied, but the gateway could not save it as the running configuration: %v", err), Report: report}
	}
	resp := control.Response{OK: true, Report: report}
	if !algsKnown {
		late, _ := d.checkAlgorithms(c)
		resp.Report = append(resp.Report, late...)
	}
	if !onTrial {
		d.clearGivenUp(st)
	}
	if onTrial {
		// Only a connection made from now on has passed the new filter.
		now := time.Now()
		m, _ := trial.Pending(d.lx.StateDir)
		if m == nil {
			return resp
		}
		m.Since, m.Deadline = now, now.Add(trial.Timeout)
		if err := trial.Arm(d.lx.StateDir, *m); err != nil {
			log.Printf("commit on trial: %v", err)
		}
		go d.trialWait(m.Deadline)
		resp.ConfirmSeconds = int(trial.Timeout.Seconds())
		resp.Report = append(resp.Report, fmt.Sprintf(
			"The admin networks or the management addresses and routes changed. Before %s, open a new connection and CONFIRM that you can still reach the gateway. If you do not, the gateway undoes the change.",
			localzone.In(m.Deadline).Format("15:04:05")))
		log.Printf("the commit changed the admin networks and is undone at %s unless it is confirmed", localzone.In(m.Deadline).Format("15:04:05"))
	}
	return resp
}

// confirmTrial keeps the commit on trial. A request that came over a
// connection which was already open at the commit shows nothing: the
// filter lets open connections continue.
func (d *daemon) confirmTrial(req control.Request) control.Response {
	m, err := trial.Pending(d.lx.StateDir)
	if err != nil {
		return fail("%v", err)
	}
	if m == nil {
		return control.Response{OK: true, Text: "There is nothing to confirm."}
	}
	if req.Since != 0 && !m.Fresh(time.Unix(0, req.Since)) {
		return fail("this connection was open before the commit. Thus it does not show that the gateway can still be reached. Try again through a new connection")
	}
	if err := trial.Clear(d.lx.StateDir); err != nil {
		return fail("%v", err)
	}
	log.Print("commit confirmed")
	if st, err := localstate.Load(d.lx.StateDir); err == nil {
		d.clearGivenUp(st)
	}
	return control.Response{OK: true, Text: "The change is confirmed. It stays."}
}

// confirmConversion keeps a first conversion that waits for its
// confirmation, as "vgw-init confirm" does (D305). Nothing waiting is not
// an error: every login asks. After the deadline the undo has begun and
// is not stopped.
func (d *daemon) confirmConversion() control.Response {
	deadline, pending, err := confirm.Pending(d.lx.StateDir)
	if !pending {
		return control.Response{OK: true, Text: "There is nothing to confirm."}
	}
	if err != nil || !time.Now().Before(deadline) {
		return fail("too late: the time expired. The gateway now undoes the setup")
	}
	if err := confirm.Confirm(d.lx.StateDir); err != nil {
		return fail("%v", err)
	}
	log.Print("conversion confirmed by a login to the web interface")
	return control.Response{OK: true, Text: "Confirmed. The setup stays."}
}

// trialWait undoes the commit on trial when its time runs out.
func (d *daemon) trialWait(deadline time.Time) {
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case <-d.ctx.Done():
		return // the marker stays; the next start undoes the commit
	case <-t.C:
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	m, err := trial.Pending(d.lx.StateDir)
	if err != nil || m == nil || !m.Deadline.Equal(deadline.UTC()) {
		return
	}
	log.Print("the commit was not confirmed in time: returning to the configuration before it")
	prev, ok := d.undoTrial(m)
	if !ok {
		return
	}
	st, err := localstate.Load(d.lx.StateDir)
	if err != nil {
		log.Printf("local state: %v", err)
		return
	}
	if _, err := d.apply(prev, st); err != nil {
		log.Printf("apply the earlier configuration: %v", err)
	}
}

// undoTrial makes the configuration before the commit on trial the running
// one again, in the store only, and ends the trial. What was committed is
// kept as the candidate, so that the admin can correct it and commit again.
func (d *daemon) undoTrial(m *trial.Marker) (*config.Config, bool) {
	defer trial.Clear(d.lx.StateDir)
	now, _ := d.store.Running()
	gw, gwName := "", ""
	if now != nil {
		gw, gwName = now.Gateway(), now.GatewayName()
	}
	prev, err := config.ParseFor([]byte(m.Previous), gw, gwName)
	if err != nil {
		log.Printf("the configuration before the unconfirmed commit cannot be read: %v; the commit stays", err)
		return nil, false
	}
	// A candidate the admin prepared meanwhile is kept as it is.
	keep, err := d.store.Candidate()
	if err != nil {
		keep = nil
	}
	if err := d.store.Promote(prev, time.Now(), "undone: the commit before was not confirmed"); err != nil {
		log.Printf("return to the configuration before the unconfirmed commit: %v", err)
		return nil, false
	}
	if keep != nil {
		_ = d.store.SetCandidate(keep)
	}
	return prev, true
}

// undoTrialAtStart runs before the running configuration is applied.
func (d *daemon) undoTrialAtStart() {
	m, err := trial.Pending(d.lx.StateDir)
	if err != nil {
		log.Printf("the record of a commit waiting for confirmation cannot be read (%v); it is dropped and the running configuration stays", err)
		_ = trial.Clear(d.lx.StateDir)
		return
	}
	if m == nil {
		return
	}
	log.Print("a commit was waiting for its confirmation when the gateway stopped: returning to the configuration before it")
	d.undoTrial(m)
}
