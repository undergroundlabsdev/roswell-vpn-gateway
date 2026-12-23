// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/confirm"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
)

// A login's confirmation keeps a first conversion in time, says that
// nothing waits when nothing does, and does not stop an undo that has
// begun (D305).
func TestConfirmConversionByLogin(t *testing.T) {
	dir := t.TempDir()
	d := &daemon{lx: &platform.Linux{StateDir: dir}}
	req := control.Request{Op: control.OpConfirm, Sub: control.ConfirmConversion}
	if r := d.opConfirm(req, nil); !r.OK || !strings.HasPrefix(r.Text, "There is nothing to confirm") {
		t.Fatalf("nothing pending: %+v", r)
	}
	if err := confirm.Arm(dir, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if r := d.opConfirm(req, nil); !r.OK || !strings.HasPrefix(r.Text, "Confirmed") {
		t.Fatalf("pending: %+v", r)
	}
	if _, pending, _ := confirm.Pending(dir); pending {
		t.Fatal("still pending after the confirmation")
	}
	if err := confirm.Arm(dir, time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if r := d.opConfirm(req, nil); r.OK {
		t.Fatalf("a late confirmation was taken: %+v", r)
	}
	if _, pending, _ := confirm.Pending(dir); !pending {
		t.Fatal("a late confirmation removed the marker")
	}
}
