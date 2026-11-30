// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package vgwd

import (
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/backup"
	"roswell-vpn-gateway/internal/control"
)

// A host key is shown with its fingerprint as OpenSSH prints it, and the
// last backup in words (D320).
func TestBackupInfo(t *testing.T) {
	if got := hostKeyOf("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"); got.Fingerprint != "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU" || got.Line == "" {
		t.Errorf("%+v", got)
	}
	at := time.Date(2026, 11, 30, 2, 30, 0, 0, time.UTC)
	info := backupInfo("ssh-ed25519 AAAAgw", backup.Last{Attempt: at, Success: at.Add(-24 * time.Hour), Error: "Permission denied (publickey)."})
	if info.PublicKey != "ssh-ed25519 AAAAgw" || info.Error != "Permission denied (publickey)." || !info.Success.Equal(at.Add(-24*time.Hour)) {
		t.Errorf("%+v", info)
	}
	if !strings.Contains(control.OpBackup, "backup") {
		t.Error(control.OpBackup)
	}
}
