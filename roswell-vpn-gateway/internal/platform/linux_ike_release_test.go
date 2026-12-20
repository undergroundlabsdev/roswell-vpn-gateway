// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The upgrade safety check for the IKE daemons themselves (D273):
// testdata/ike-daemon holds the settings file and the service as the
// release in use writes them. When this program writes either differently,
// vgwd restarts every IKE daemon on the gateways that are upgraded, and
// every tunnel is negotiated again. The files are recorded with
// ROSWELL_RECORD=ike-daemon, and changed only by a decision that says an
// upgrade does that, or by one that changes the logging alone, which does
// not restart a daemon (ikeRestartKey, D339; the file of before is kept
// beside it for TestLogChangeAloneDoesNotRestart).
func TestIKEDaemonFilesStayTheSame(t *testing.T) {
	dir := filepath.Join("testdata", "ike-daemon")
	out := Instance{Kind: Outside, Number: 1}
	got := map[string]string{
		"strongswan.conf": ikeSettingsText([]string{"enX1", "enX1.300"}, ikeUser(out), "/run/roswell/ike/"+out.Label()+"/charon.vici"),
		"ike.service":     ikeUnitText(out.Label(), out.Label(), "/etc/roswell/ike/"+out.Label()+"/strongswan.conf", "/run/roswell/ike/"+out.Label()),
	}
	for name, text := range got {
		file := filepath.Join(dir, name)
		if os.Getenv("ROSWELL_RECORD") == "ike-daemon" {
			if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("%v (record it once with ROSWELL_RECORD=ike-daemon)", err)
		}
		if text != string(want) {
			t.Errorf("%s differs from the release in use: an upgrade would restart every IKE daemon.\nwant:\n%s\ngot:\n%s", name, want, text)
		}
	}
}

// Each line of the IKE daemon's log reaches the journal once (D339): one
// syslog logger, which names the VPN Connection, and the journal's own
// logger off. The auth logger of before wrote each line of level 0 a
// second time.
func TestIKELogOnce(t *testing.T) {
	text := ikeSettingsText([]string{"enX1"}, "vgw-ike-out-01", "/run/roswell/ike/VR-OUT-0001/charon.vici")
	for _, want := range []string{"  journal {\n    default = -1\n  }\n", "  syslog {\n    daemon {\n      ike_name = yes\n    }\n  }\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("settings lack %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "auth {") || strings.Count(text, "ike_name") != 1 {
		t.Errorf("more than one logger:\n%s", text)
	}
}

// A change of the logging alone does not restart the daemon at the upgrade,
// so its tunnels stay up; it takes effect at the daemon's next start. Any
// other change still restarts it (D339).
func TestLogChangeAloneDoesNotRestart(t *testing.T) {
	l, _ := root(t)
	ctx := context.Background()
	out := Instance{Kind: Outside, Number: 1}
	recorded, err := os.ReadFile(filepath.Join("testdata", "ike-daemon", "strongswan.conf.before-d339"))
	if err != nil {
		t.Fatal(err)
	}
	// The socket is under the test's root.
	before := []byte(strings.Replace(string(recorded), "unix:///run/roswell/ike/VR-OUT-0001/charon.vici", "unix://"+filepath.Join(l.ikeRun(out), "charon.vici"), 1))
	settings := filepath.Join(l.ikeDir(out), "strongswan.conf")
	if err := os.MkdirAll(filepath.Dir(settings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, before, 0o600); err != nil {
		t.Fatal(err)
	}
	restart, err := l.WriteIKE(ctx, out, []string{"enX1", "enX1.300"}, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	now, _ := os.ReadFile(settings)
	if restart || string(now) == string(before) || strings.Contains(string(now), "auth {") {
		t.Fatalf("restart %v; settings now:\n%s", restart, now)
	}
	// Written again unchanged: nothing to do.
	if restart, err := l.WriteIKE(ctx, out, []string{"enX1", "enX1.300"}, "", nil); err != nil || restart {
		t.Fatalf("restart %v, %v", restart, err)
	}
	// Another port: the daemon reads its interfaces only when it starts.
	if restart, err := l.WriteIKE(ctx, out, []string{"enX1"}, "", nil); err != nil || !restart {
		t.Fatalf("a changed port does not restart: %v, %v", restart, err)
	}
	// The same from the file of before.
	if err := os.WriteFile(settings, before, 0o600); err != nil {
		t.Fatal(err)
	}
	if restart, err := l.WriteIKE(ctx, out, []string{"enX1"}, "", nil); err != nil || !restart {
		t.Fatalf("a changed port with the logging of before does not restart: %v, %v", restart, err)
	}
}
