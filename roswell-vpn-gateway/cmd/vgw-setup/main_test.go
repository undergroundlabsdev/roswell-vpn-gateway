// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/setup"
)

// The picture is left out on a serial console, shown on the screen and in
// a terminal session (D308).
func TestSerial(t *testing.T) {
	for c, want := range map[string]bool{"ttyS0": true, "ttyAMA0": true, "hvc0": true, "ttyUSB0": true, "tty1": false, "pts/0": false, "": false} {
		if serial(c) != want {
			t.Errorf("%q: %v", c, !want)
		}
	}
	if len(ufoArt) == 0 || len(ufoArt) > 8 {
		t.Errorf("the picture has %d lines", len(ufoArt))
	}
}

// The address screen speaks of a fixed address only when one is chosen
// (D355).
func TestAddressIntro(t *testing.T) {
	if s := addressIntro("enX0", true); !strings.Contains(s, "fixed address") {
		t.Errorf("fixed: %q", s)
	}
	if s := addressIntro("enX0", false); strings.Contains(s, "fixed") || !strings.Contains(s, "DHCP") {
		t.Errorf("DHCP: %q", s)
	}
}

// The name screen does not promise that names are looked up in the domain
// when DHCP gives the DNS servers, and resolv.conf with them (D325, D355).
func TestNameIntro(t *testing.T) {
	lookup := "looked up in this one"
	if s := nameIntro(setup.Answers{DHCP: true}, false); strings.Contains(s, lookup) || !strings.Contains(s, "come from DHCP") {
		t.Errorf("DHCP without DNS servers: %q", s)
	}
	if s := nameIntro(setup.Answers{DHCP: true, DNS: []string{"10.0.0.53"}}, false); !strings.Contains(s, lookup) {
		t.Errorf("DHCP with DNS servers entered: %q", s)
	}
	if s := nameIntro(setup.Answers{Address: "10.0.0.2"}, false); !strings.Contains(s, lookup) {
		t.Errorf("fixed address: %q", s)
	}
	if s := nameIntro(setup.Answers{}, true); strings.Contains(s, lookup) || !strings.Contains(s, "kept") {
		t.Errorf("port kept: %q", s)
	}
	// The screen says where to change the name and the domain later (D376).
	for _, a := range []setup.Answers{{DHCP: true}, {Address: "10.0.0.2"}} {
		if s := nameIntro(a, false); !strings.HasSuffix(s, "To change the name or the domain later, use Management, Host Name and DNS in the web interface.") {
			t.Errorf("no word of the web interface: %q", s)
		}
	}
}

// The Administrator screen explains the SSH key to somebody who has none,
// and the summary says who gets in over SSH (D362).
func TestSSHInTheWizard(t *testing.T) {
	if s := sshIntro(false); !strings.Contains(s, "console always work") || strings.Contains(s, "connected") {
		t.Errorf("%q", s)
	}
	if s := sshIntro(true); !strings.Contains(s, "connected over SSH with a password now") {
		t.Errorf("%q", s)
	}
	keys, err := setup.SSHKey(" ")
	if err != nil || len(keys) != 0 || !strings.Contains(sshSummary(keys), "no key yet") {
		t.Errorf("left empty: %v %v %q", keys, err, sshSummary(keys))
	}
	keys, err = setup.SSHKey("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop")
	if err != nil || sshSummary(keys) != "admin, with the key alice@laptop (Ed25519)" {
		t.Errorf("%v %q", err, sshSummary(keys))
	}
	if _, err := setup.SSHKey("my key"); err == nil {
		t.Error("anything was taken for a key")
	}
}
