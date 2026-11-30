// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import "testing"

func TestLabels(t *testing.T) {
	for in, want := range map[Instance]string{
		{Kind: Hold}:                 "VR-HOLD",
		{Kind: Outside, Number: 1}:   "VR-OUT-0001",
		{Kind: Outside, Number: 12}:  "VR-OUT-0012",
		{Kind: VPN, Number: 1}:       "VR-01",
		{Kind: VPN, Number: 4200000}: "VR-4200000",
	} {
		if err := in.Valid(); err != nil {
			t.Errorf("%v: %v", in, err)
		}
		if got := in.Label(); got != want {
			t.Errorf("%v: label %q, want %q", in, got, want)
		}
	}
	for _, in := range []Instance{{}, {Kind: Outside}, {Kind: Outside, Number: 999}, {Kind: VPN, Number: 4200001}, {Kind: Hold, Number: 1}} {
		if in.Valid() == nil {
			t.Errorf("%+v accepted", in)
		}
	}
}

// The contract every backend must keep (SPEC §2.1 rule 9), run here against
// the in-memory backend.
func TestSystemContract(t *testing.T) {
	var s System = NewFake()
	ctx := t.Context()
	for i := 0; i < 2; i++ {
		if err := s.HardenMemory(ctx); err != nil {
			t.Fatal(err)
		}
	}
	changed, err := s.StartAtBoot(ctx, "/usr/sbin/vgwd")
	if err != nil || !changed {
		t.Fatalf("first: changed=%v err=%v", changed, err)
	}
	changed, err = s.StartAtBoot(ctx, "/usr/sbin/vgwd")
	if err != nil || changed {
		t.Fatalf("second: changed=%v err=%v", changed, err)
	}
	if got := s.(*Fake).Log; len(got) != 2 {
		t.Fatalf("log %v: repeated calls must change nothing", got)
	}
}
