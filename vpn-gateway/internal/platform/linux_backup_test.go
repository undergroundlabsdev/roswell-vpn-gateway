// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The backups' SSH (D320): the gateway's key made once; the server's keys
// read; an upload with the pinned key alone and the gateway's key alone,
// its directory quoted in the batch.
func TestBackupSSH(t *testing.T) {
	var ran []string
	var batch, knownHosts string
	dir := t.TempDir()
	l := &Linux{SysRoot: t.TempDir(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		switch name {
		case "ssh-keygen":
			f := args[len(args)-1]
			_ = os.WriteFile(f, []byte("PRIVATE"), 0o600)
			_ = os.WriteFile(f+".pub", []byte("ssh-ed25519 AAAAgw roswell@gw1\n"), 0o644)
		case "ssh-keyscan":
			return []byte("# backup.lab.test:22 SSH-2.0-OpenSSH_10.0\nbackup.lab.test ssh-ed25519 AAAAhost\nbackup.lab.test ecdsa-sha2-nistp256 AAAAec\n"), nil
		case "sftp":
			for i, a := range args {
				if a == "-b" {
					b, _ := os.ReadFile(args[i+1])
					batch = string(b)
				}
				if f, ok := strings.CutPrefix(a, "UserKnownHostsFile="); ok {
					b, _ := os.ReadFile(f)
					knownHosts = string(b)
				}
				_ = i
			}
		}
		return nil, nil
	}}
	pub, err := l.BackupKey(context.Background(), dir, "gw1")
	if err != nil || pub != "ssh-ed25519 AAAAgw roswell@gw1" {
		t.Fatalf("%q %v", pub, err)
	}
	if pub, _ := l.BackupKey(context.Background(), dir, "gw1"); pub == "" || len(ran) != 1 {
		t.Errorf("the key was made again: %v", ran)
	}
	keys, err := l.BackupScan(context.Background(), "backup.lab.test", 22)
	if err != nil || strings.Join(keys, "|") != "ssh-ed25519 AAAAhost|ecdsa-sha2-nistp256 AAAAec" {
		t.Fatalf("%v %v", keys, err)
	}
	s := BackupSSH{Server: "backup.lab.test", Port: 2222, User: "roswell", HostKey: "ssh-ed25519 AAAAhost", Dir: dir}
	if err := l.BackupPut(context.Background(), s, "/run/roswell/b.bundle", "/srv/my backups", "gw1-20261130-0230.bundle"); err != nil {
		t.Fatal(err)
	}
	last := ran[len(ran)-1]
	for _, want := range []string{"sftp -F /dev/null ", "-P 2222", "-i " + filepath.Join(dir, "id_ed25519"), "IdentitiesOnly=yes", "UserKnownHostsFile=" + dir + "/call-",
		"StrictHostKeyChecking=yes", "HostKeyAlias=roswell-backup", "BatchMode=yes", "roswell@backup.lab.test"} {
		if !strings.Contains(last, want) {
			t.Errorf("%q lacks %q", last, want)
		}
	}
	if batch != `put "/run/roswell/b.bundle" "/srv/my backups/gw1-20261130-0230.bundle"`+"\n" {
		t.Errorf("batch %q", batch)
	}
	if knownHosts != "roswell-backup ssh-ed25519 AAAAhost\n" {
		t.Errorf("known hosts %q", knownHosts)
	}
	// Each call's files are its own, and gone after it: a test and a
	// backup at the same minute do not take each other's.
	if left, _ := filepath.Glob(filepath.Join(dir, "call-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
	// An IPv6 server in brackets, or sftp reads its first part as the host.
	s.Server = "fd00:7ac0:face:3104::13"
	if err := l.BackupTest(context.Background(), s, "/srv"); err != nil {
		t.Fatal(err)
	}
	if last := ran[len(ran)-1]; !strings.HasSuffix(last, " roswell@[fd00:7ac0:face:3104::13]") {
		t.Errorf("%q", last)
	}
}
