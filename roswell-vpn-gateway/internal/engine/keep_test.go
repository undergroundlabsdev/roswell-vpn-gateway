// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/platform"
)

const keepLabel = "VR-OUT-0001"

// keepRig is an engine with one VPN Connection, t, kept up in OUT-0001.
func keepRig() (*Engine, *platform.Fake, *[]string) {
	f := &platform.Fake{SAs: map[string][]platform.IKESA{}}
	e := &Engine{P: f}
	e.setStarts(map[string][]string{keepLabel: {"t"}})
	var said []string
	return e, f, &said
}

func (e *Engine) keepAt(at time.Time, said *[]string) {
	e.KeepUp(context.Background(), at, func(format string, a ...any) { *said = append(*said, fmt.Sprintf(format, a...)) })
}

func starts(f *platform.Fake) int {
	n := 0
	for _, l := range f.Log {
		if l == "initiate t in "+keepLabel {
			n++
		}
	}
	return n
}

// A VPN Connection whose peer refused it (the IKE daemon then has no IKE SA
// for it and starts nothing) is started again by vgwd: after a look's
// grace, then after 30 seconds, 1, 2 and 4 minutes, then every 5 minutes,
// until it is up (D355). Before, it stayed down until an admin or traffic
// started it.
func TestKeepUpStartsARefusedConnectionAgain(t *testing.T) {
	e, f, said := keepRig()
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	e.keepAt(t0, said)
	if starts(f) != 0 {
		t.Fatal("started at the first look: the peer has a moment to start it itself")
	}
	var at []time.Duration
	for s := time.Duration(0); s <= 20*time.Minute; s += KeepEvery {
		before := starts(f)
		e.keepAt(t0.Add(s), said)
		if starts(f) > before {
			at = append(at, s)
		}
	}
	want := []time.Duration{5 * time.Second, 35 * time.Second, 95 * time.Second, 215 * time.Second, 455 * time.Second,
		755 * time.Second, 1055 * time.Second}
	if !slices.Equal(at, want) {
		t.Fatalf("started at %v, want %v", at, want)
	}
	if len(*said) != 5 || !strings.Contains((*said)[0], "has no tunnel: this gateway starts it (start 1; if it does not come up, again in 30s)") {
		t.Fatalf("said %q", *said)
	}
	// The peer is configured now: the next start brings it up, and the
	// waits begin again from the start after it goes down again.
	f.Initiated = func(label, name string) {
		f.SAs[label] = []platform.IKESA{{ID: 9, Name: name, State: "ESTABLISHED", Initiator: true, SPI: "aa", Children: 1}}
	}
	e.keepAt(t0.Add(1355*time.Second), said)
	e.keepAt(t0.Add(1360*time.Second), said)
	if last := (*said)[len(*said)-1]; last != "VPN Connection t is up again, after 8 start(s) by this gateway" {
		t.Fatalf("said %q", last)
	}
	n := starts(f)
	e.keepAt(t0.Add(1365*time.Second), said)
	if starts(f) != n {
		t.Fatal("started while up")
	}
}

// A peer that closed the tunnel and starts it again itself, within the
// grace, is left to do so: no second IKE SA from this end.
func TestKeepUpLeavesThePeerToStartItself(t *testing.T) {
	e, f, said := keepRig()
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	f.SAs[keepLabel] = []platform.IKESA{{ID: 1, Name: "t", State: "ESTABLISHED", SPI: "01", Children: 1}}
	e.keepAt(t0, said)
	f.SAs[keepLabel] = nil // the peer closed it
	e.keepAt(t0.Add(KeepEvery), said)
	f.SAs[keepLabel] = []platform.IKESA{{ID: 2, Name: "t", State: "CONNECTING", SPI: "02"}}
	e.keepAt(t0.Add(2*KeepEvery), said)
	f.SAs[keepLabel] = []platform.IKESA{{ID: 2, Name: "t", State: "ESTABLISHED", SPI: "02", Children: 1}}
	e.keepAt(t0.Add(3*KeepEvery), said)
	if starts(f) != 0 || len(*said) != 0 {
		t.Fatalf("started %d, said %q", starts(f), *said)
	}
	// Not started by the peer: this end starts it after the grace.
	f.SAs[keepLabel] = nil
	e.keepAt(t0.Add(4*KeepEvery), said)
	e.keepAt(t0.Add(5*KeepEvery), said)
	if starts(f) != 1 {
		t.Fatalf("started %d times", starts(f))
	}
}

// An IKE SA without a CHILD SA (the peer closed only the tunnel) is given
// one: the start reuses the IKE SA.
func TestKeepUpStartsAMissingChildSA(t *testing.T) {
	e, f, said := keepRig()
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	f.SAs[keepLabel] = []platform.IKESA{{ID: 4, Name: "t", State: "ESTABLISHED", Initiator: true, SPI: "04"}}
	e.keepAt(t0, said)
	e.keepAt(t0.Add(KeepEvery), said)
	if starts(f) != 1 || !strings.Contains((*said)[0], "has IKE SA #4 without a CHILD SA") {
		t.Fatalf("started %d, said %q", starts(f), *said)
	}
}

// An attempt of this end's own, still being negotiated at two looks while
// the peer's IKE SA is up, is closed: it would become a second IKE SA, as
// on gw1 toward roswell-iso on 2026-12-08 (D355).
func TestKeepUpClosesAnAttemptThatWouldBeASecondSA(t *testing.T) {
	e, f, said := keepRig()
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	f.SAs[keepLabel] = []platform.IKESA{
		{ID: 12, Name: "t", State: "ESTABLISHED", SPI: "43ac", Children: 1},
		{ID: 11, Name: "t", State: "CONNECTING", Initiator: true, SPI: "b52f"},
	}
	e.keepAt(t0, said)
	if len(f.Log) != 0 {
		t.Fatalf("acted at the first look: %v", f.Log)
	}
	e.keepAt(t0.Add(KeepEvery), said)
	if !slices.Equal(f.Log, []string{"close IKE_SA #11 t in " + keepLabel + " at once"}) {
		t.Fatalf("log %v", f.Log)
	}
	// The peer's own attempt is never closed.
	e2, f2, said2 := keepRig()
	f2.SAs[keepLabel] = []platform.IKESA{
		{ID: 12, Name: "t", State: "ESTABLISHED", Initiator: true, SPI: "43ac", Children: 1},
		{ID: 13, Name: "t", State: "CONNECTING", SPI: "c0de"},
	}
	e2.keepAt(t0, said2)
	e2.keepAt(t0.Add(KeepEvery), said2)
	if len(f2.Log) != 0 {
		t.Fatalf("closed the peer's attempt: %v", f2.Log)
	}
}

// Two IKE SAs up at two looks: the one without a CHILD SA goes, whichever
// end started it; of two that carry CHILD SAs, both ends keep the one with
// the lowest initiator SPI and each closes only what it started.
func TestKeepUpClosesASecondSA(t *testing.T) {
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name  string
		sas   []platform.IKESA
		close []uint32
	}{
		{"gw1 and roswell-iso, 2026-12-09", []platform.IKESA{
			{ID: 12, Name: "t", State: "ESTABLISHED", SPI: "43ac6df9f4d3e552", Children: 1},
			{ID: 11, Name: "t", State: "ESTABLISHED", Initiator: true, SPI: "b52f30fd63bee754"},
		}, []uint32{11}},
		{"the peer's without a CHILD SA", []platform.IKESA{
			{ID: 1, Name: "t", State: "ESTABLISHED", SPI: "01"},
			{ID: 2, Name: "t", State: "ESTABLISHED", Initiator: true, SPI: "02", Children: 1},
		}, []uint32{1}},
		{"both carry, this end's has the lowest SPI", []platform.IKESA{
			{ID: 1, Name: "t", State: "ESTABLISHED", Initiator: true, SPI: "0a", Children: 1},
			{ID: 2, Name: "t", State: "ESTABLISHED", SPI: "0b", Children: 1},
		}, nil},
		{"both carry, the peer's has the lowest SPI", []platform.IKESA{
			{ID: 1, Name: "t", State: "ESTABLISHED", Initiator: true, SPI: "0c", Children: 1},
			{ID: 2, Name: "t", State: "ESTABLISHED", SPI: "0b", Children: 1},
		}, []uint32{1}},
		{"neither carries", []platform.IKESA{
			{ID: 1, Name: "t", State: "ESTABLISHED", Initiator: true, SPI: "0c"},
			{ID: 2, Name: "t", State: "ESTABLISHED", SPI: "0b"},
		}, []uint32{1}},
		{"one up", []platform.IKESA{{ID: 1, Name: "t", State: "ESTABLISHED", SPI: "0c", Children: 1}}, nil},
	} {
		e, f, said := keepRig()
		f.SAs[keepLabel] = c.sas
		e.keepAt(t0, said)
		if len(f.Log) != 0 {
			t.Errorf("%s: acted at the first look: %v", c.name, f.Log)
			continue
		}
		e.keepAt(t0.Add(KeepEvery), said)
		var want []string
		for _, id := range c.close {
			want = append(want, fmt.Sprintf("close IKE_SA #%d t in %s at once", id, keepLabel))
		}
		var got []string
		for _, l := range f.Log {
			if strings.HasPrefix(l, "close") {
				got = append(got, l)
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", c.name, got, want)
		}
	}
}

// What an apply loads is what is kept up; a VPN Connection that waits for
// its peer is not.
func TestApplyKeepsWhatStartsByItself(t *testing.T) {
	e, _, _, c, st := setup(t)
	if _, err := e.Apply(context.Background(), c, st); err != nil {
		t.Fatal(err)
	}
	if got := e.keepNames(); !slices.Equal(got[keepLabel], []string{"site-b"}) || len(got) != 1 {
		t.Fatalf("kept up: %v", got)
	}
	c.VPNConnections[0].Negotiation = "wait"
	if _, err := e.Apply(context.Background(), c, st); err != nil {
		t.Fatal(err)
	}
	if got := e.keepNames(); len(got) != 0 {
		t.Fatalf("kept up: %v", got)
	}
}
