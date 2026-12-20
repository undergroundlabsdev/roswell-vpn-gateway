// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/supervise"
)

// F37 (D363): a host in the management network does not end an open join
// for the new member: each address has its own tries, what carries no proof
// is none, and only very many wrong passwords together end it.
func TestAJoinIsNotEndedByAnybody(t *testing.T) {
	at := time.Now()
	d, _ := crlDaemon(t, &at)
	d.accounts = newAccountsSync(d)
	c, dir := &clusterCtl{d: d, sup: supervise.New(func(string, ...any) {})}, d.lx.StateDir
	d.cluster = c
	open := func() {
		t.Helper()
		if err := cluster.SaveState(dir, &cluster.State{Mode: cluster.ModeEstablish, Until: time.Now().Add(time.Minute).Unix()}); err != nil {
			t.Fatal(err)
		}
		c.password, c.fails, c.failsBy, c.token = "correct horse", 0, nil, ""
	}
	verify := func(from string, proof []byte) control.Response {
		b, _ := json.Marshal(cluster.ProofQuestion{Exporter: []byte("e"), ServerCert: "c", Role: cluster.RoleNewMember, Proof: proof, From: from})
		return c.fromProcess(control.Request{Op: control.OpCluster, Sub: cluster.AskVerify, Text: string(b)})
	}
	right := cluster.Proof("correct horse", []byte("e"), "c", cluster.RoleNewMember)
	open()
	for i := 0; i < 200; i++ {
		verify("10.0.0.66", nil)
		verify("10.0.0.7", nil) // the new member itself, when it was one before
		verify("10.0.0.66", []byte("wrong"))
	}
	if r := verify("10.0.0.66", right); r.OK {
		t.Error("an address goes on after five wrong passwords")
	}
	if r := verify("10.0.0.7", right); !r.OK {
		t.Errorf("the new member after another host's tries: %s", r.Error)
	}
	// Nor does one host with many addresses of its IPv6 network (D364): they
	// have a share of the tries together, and the rest is for the others.
	open()
	for i := 0; i < 2*cluster.EnrolTotal; i++ {
		verify(fmt.Sprintf("2001:db8:1:2::%x", i/cluster.EnrolAttempts+16), []byte("wrong"))
	}
	if r := verify("2001:db8:1:2::ffff", right); r.OK || !strings.Contains(r.Error, "IPv4") {
		t.Errorf("that network goes on: %+v", r)
	}
	for _, from := range []string{"10.0.0.7", "2001:db8:1:3::7"} {
		if r := verify(from, right); !r.OK {
			t.Errorf("the new member at %s after %d tries from one IPv6 network: %s", from, 2*cluster.EnrolTotal, r.Error)
		}
	}
	open()
	n := 0
	for i := 0; i < 1000 && c.password != ""; i++ {
		verify(fmt.Sprint("10.0.1.", i/cluster.EnrolAttempts), []byte("wrong"))
		n++
	}
	if n != cluster.EnrolTotal {
		t.Errorf("the join ended after %d wrong passwords, not %d", n, cluster.EnrolTotal)
	}
	if r := verify("10.0.0.7", right); r.OK {
		t.Error("a join that ended goes on")
	}
	for i := 0; ; i++ {
		if st, _ := cluster.LoadState(dir); st != nil && st.Mode == cluster.ModeDisabled && strings.Contains(st.LastError, "100 joins") {
			break
		} else if i > 100 {
			t.Fatalf("%+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
