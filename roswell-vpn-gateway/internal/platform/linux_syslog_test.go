// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/watch"
)

// Remote syslog (D319): the file and the CAs written for root alone, the
// watch asked to run the daemon; switched off, the daemon stopped and the
// files gone.
func TestApplySyslog(t *testing.T) {
	l := &Linux{SysRoot: t.TempDir()}
	prog := l.path(syslogProgram)
	_ = os.MkdirAll(filepath.Dir(prog), 0o755)
	_ = os.WriteFile(prog, nil, 0o755)
	cas := map[string][]byte{"/etc/roswell/syslog/ca-1.pem": []byte("PEM")}
	changed, err := l.ApplySyslog(context.Background(), "conf", cas, true)
	if err != nil || !changed {
		t.Fatalf("%v %v", changed, err)
	}
	if b, _ := os.ReadFile(l.path("/etc/roswell/syslog/ca-1.pem")); string(b) != "PEM" {
		t.Errorf("CA file: %q", b)
	}
	if fi, err := os.Stat(l.path("/etc/roswell/syslog/rsyslog.conf")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the file: %v %v", fi, err)
	}
	if fi, err := os.Stat(l.path("/var/spool/roswell-rsyslog")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the queue's directory: %v %v", fi, err)
	}
	want, _ := watch.ReadWant(l.SysRoot)
	if len(want.Daemons) != 1 || want.Daemons[0].Name != "rsyslogd" || !strings.Contains(strings.Join(want.Daemons[0].Argv, " "), "-n -f /etc/roswell/syslog/rsyslog.conf") {
		t.Errorf("the watchdog was asked %+v", want)
	}
	if again, _ := l.ApplySyslog(context.Background(), "conf", cas, true); again {
		t.Error("the same again changed something")
	}
	if changed, err := l.ApplySyslog(context.Background(), "", nil, false); err != nil || !changed {
		t.Fatalf("off: %v %v", changed, err)
	}
	if want, _ := watch.ReadWant(l.SysRoot); len(want.Daemons) != 0 {
		t.Errorf("still wanted: %+v", want)
	}
	if _, err := os.Stat(l.path("/etc/roswell/syslog")); err == nil {
		t.Error("the files stay")
	}
}
