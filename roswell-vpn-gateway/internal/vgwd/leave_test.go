// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/supervise"
)

func clusterDaemon(t *testing.T) (*daemon, *platform.Fake, *clusterCtl) {
	t.Helper()
	at := time.Now().Truncate(time.Second)
	d, f := crlDaemon(t, &at)
	d.accounts = newAccountsSync(d)
	d.cluster = &clusterCtl{d: d, sup: supervise.New(func(string, ...any) {})}
	if _, err := identity.Ensure(d.lx.StateDir, identity.Host{Name: "gw1"}, at); err != nil {
		t.Fatal(err)
	}
	// What the operations start in the background ends with this lock.
	t.Cleanup(func() { letFinish(d) })
	return d, f, d.cluster
}

func letFinish(d *daemon) {
	time.Sleep(50 * time.Millisecond)
	for i := 0; i < 500; i++ {
		if d.mu.TryLock() {
			d.mu.Unlock()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// askCluster is "vgw cluster", through handle as a request comes (D365):
// called by itself, the function behind it does not have vgwd's lock.
func askCluster(t *testing.T, d *daemon, sub, text string) control.Response {
	t.Helper()
	done := make(chan control.Response, 1)
	go func() { done <- d.handle(control.Request{Op: control.OpCluster, Sub: sub, Text: text, Root: true}) }()
	select {
	case r := <-done:
		return r
	case <-time.After(15 * time.Second):
		t.Fatalf("cluster %s: vgwd does not answer any more", sub)
	}
	return control.Response{}
}

func caOf(t *testing.T, d *daemon) string {
	t.Helper()
	id, err := identity.Load(d.lx.StateDir)
	if err != nil || !id.HasCAKey || id.Gateway.CheckSignatureFrom(id.CA) != nil {
		t.Fatalf("%v %+v", err, id)
	}
	return identity.Fingerprint(id.CA)
}

func saveState(t *testing.T, d *daemon, st cluster.State) {
	t.Helper()
	if err := cluster.SaveState(d.lx.StateDir, &st); err != nil {
		t.Fatal(err)
	}
}

func aMember() cluster.State {
	return cluster.State{Mode: cluster.ModeClustered, Established: true, Peer: &cluster.Member{UUID: "22222222-2222-4222-8222-222222222222", Name: "gw2", Addresses: []string{"192.0.2.9"}}}
}

// F29 (D361): the member that leaves gets a ClusterCA of its own, whose key
// the other does not hold, and so does a gateway that establishes a
// cluster, whatever it was a member of before. The join that is called off
// changes nothing.
func TestLeavingAndEstablishingMakeANewCA(t *testing.T) {
	d, f, c := clusterDaemon(t)
	shared := caOf(t, d)
	n := len(f.Log)
	saveState(t, d, aMember())
	if r := askCluster(t, d, "leave", ""); !r.OK {
		t.Fatalf("%+v", r)
	}
	letFinish(d)
	alone := caOf(t, d)
	if alone == shared {
		t.Error("the CA whose key the other member holds is still this gateway's")
	}
	if rs := ikeRestarts(f, n); len(rs) != 0 {
		t.Errorf("leaving touched the tunnels: %v", rs)
	}
	// Left with an earlier release, which kept the CA: establish makes one.
	if r := askCluster(t, d, "establish", `{"password":"correct horse battery"}`); !r.OK {
		t.Fatalf("%+v", r)
	}
	letFinish(d)
	open := caOf(t, d)
	if open == alone {
		t.Error("a cluster was established on a CA that was there before")
	}
	if r := askCluster(t, d, "leave", ""); !r.OK || caOf(t, d) != open {
		t.Errorf("a join that was called off: %+v", r)
	}
	c.timer.Stop()
}

// vgwd answers every question about the cluster, in every mode, and the
// next one too.
func TestEveryClusterOperationIsAnswered(t *testing.T) {
	d, _, c := clusterDaemon(t)
	for _, st := range []cluster.State{{Mode: cluster.ModeDisabled}, {Mode: cluster.ModeDisabled, NewCA: true}, {Mode: cluster.ModeEstablish}, {Mode: cluster.ModeNewMember}, aMember()} {
		for sub, text := range map[string]string{"status": "", "resolve": `{"keep":"mine"}`, "establish": `{"password":"correct horse battery"}`,
			"join": `{"password":"correct horse battery","address":"192.0.2.9"}`, "rehome": "", "leave": "", "nonsense": ""} {
			saveState(t, d, st)
			askCluster(t, d, sub, text)
			askCluster(t, d, "status", "")
			if c.timer != nil {
				c.timer.Stop()
			}
		}
	}
}

// vgwd may stop between leaving and the new CA (D365): that one is due is
// kept, and the next start, another leave, or the next cluster makes it.
func TestALeaveCutShortIsFinished(t *testing.T) {
	d, _, c := clusterDaemon(t)
	shared := caOf(t, d)
	saveState(t, d, aMember())
	// No new CA can be made without the UUID.
	dir := filepath.Join(d.lx.StateDir, identity.Dir)
	if err := os.Rename(filepath.Join(dir, "gateway-uuid"), filepath.Join(dir, "away")); err != nil {
		t.Fatal(err)
	}
	if r := askCluster(t, d, "leave", ""); r.OK || !strings.Contains(r.Error, "left the cluster, but a new ClusterCA could not be made") {
		t.Fatalf("%+v", r)
	}
	c.atStart()
	if st, _ := cluster.LoadState(d.lx.StateDir); st.Mode != cluster.ModeDisabled || !st.NewCA {
		t.Fatalf("that a new CA is due is forgotten: %+v", st)
	}
	if err := os.Rename(filepath.Join(dir, "away"), filepath.Join(dir, "gateway-uuid")); err != nil {
		t.Fatal(err)
	}
	c.atStart()
	first := caOf(t, d)
	if st, _ := cluster.LoadState(d.lx.StateDir); first == shared || st.NewCA {
		t.Fatalf("the next start did not finish it: %+v", st)
	}
	if c.atStart(); caOf(t, d) != first {
		t.Error("every start makes a new CA")
	}
	saveState(t, d, cluster.State{Mode: cluster.ModeDisabled, NewCA: true})
	if r := askCluster(t, d, "leave", ""); !r.OK || caOf(t, d) == first {
		t.Errorf("by another leave: %+v", r)
	}
}

// What the channel's process and the timers found out a while ago does not
// undo what an admin did meanwhile (D365).
func TestALeaveStays(t *testing.T) {
	d, _, c := clusterDaemon(t)
	was := aMember()
	saveState(t, d, was)
	if r := askCluster(t, d, "leave", ""); !r.OK {
		t.Fatalf("%+v", r)
	}
	mode := func() string { st, _ := cluster.LoadState(d.lx.StateDir); return st.Mode }
	was.Rehome = true
	c.askSeen(control.Request{Text: `{"ok":true,"peer":{"me":{"uuid":"22222222-2222-4222-8222-222222222222","name":"gw2","addresses":["192.0.2.10"]}}}`}, &was)
	if mode() != cluster.ModeDisabled {
		t.Error("a visit that was under way made the gateway a member again")
	}
	saveState(t, d, was)
	if c.expire(cluster.ModeEstablish); mode() != cluster.ModeClustered {
		t.Error("the end of a join's time ended the cluster")
	}
}
