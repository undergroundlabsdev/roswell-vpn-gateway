// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"os"
	"path/filepath"
	"testing"
)

// The upgrade safety check for the IKE daemons themselves (D273):
// testdata/ike-daemon holds the settings file and the service as the
// release in use writes them. When this program writes either differently,
// vgwd restarts every IKE daemon on the gateways that are upgraded, and
// every tunnel is negotiated again. The files are recorded with
// ROSWELL_RECORD=ike-daemon, and changed only by a decision that says an
// upgrade does that.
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
