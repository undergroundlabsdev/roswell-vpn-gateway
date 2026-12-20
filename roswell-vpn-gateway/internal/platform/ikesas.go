// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// IKESA is one IKE SA of an IKE daemon, as the daemon lists it (D331).
type IKESA struct {
	ID    uint32 // the daemon's own number for it
	Name  string // its VPN Connection
	State string // ESTABLISHED, CONNECTING, DELETING...
	// The two ends it runs between. Not valid when the daemon names
	// none (%any).
	Local, Remote netip.Addr
	// RemoteID is the identity the peer proved ("%any" before it has).
	RemoteID string
	// Initiator: this gateway started it (its own SPI is the initiator's,
	// marked "_i*"). SPI is the initiator's SPI, which both ends know
	// alike (D355).
	Initiator bool
	SPI       string
	// Children counts its CHILD SAs that are installed.
	Children int
}

var (
	reSAHead = regexp.MustCompile(`^(\S+): #(\d+), (\w+), IKEv[12](?:, ([0-9a-f]+)_i(\*?) [0-9a-f]+_r\*?)?`)
	// A CHILD SA below it: "  name: #34, reqid 1, INSTALLED, ...".
	reChild = regexp.MustCompile(`^  \S+: #\d+, reqid \d+, (\w+),`)
	// An identity may hold spaces and quotes (a distinguished name): the
	// address is after the last "' @ ".
	reSAEnd = regexp.MustCompile(`^  (local|remote)\s+'(.*)' @ ([^\s\[]+)\[\d+\]`)
)

// ParseIKESAs reads the IKE SAs from the daemon's own listing of its
// tunnels (swanctl --list-sas). The CHILD SAs below each are not needed.
func ParseIKESAs(text string) []IKESA {
	var out []IKESA
	var cur *IKESA
	for _, ln := range strings.Split(text, "\n") {
		if m := reSAHead.FindStringSubmatch(ln); m != nil {
			id, err := strconv.ParseUint(m[2], 10, 32)
			if err != nil {
				cur = nil
				continue
			}
			out = append(out, IKESA{ID: uint32(id), Name: m[1], State: m[3], SPI: m[4], Initiator: m[5] == "*"})
			cur = &out[len(out)-1]
			continue
		}
		if cur == nil {
			continue
		}
		if m := reChild.FindStringSubmatch(ln); m != nil {
			if m[1] == "INSTALLED" {
				cur.Children++
			}
			continue
		}
		if m := reSAEnd.FindStringSubmatch(ln); m != nil {
			if m[1] == "remote" {
				cur.RemoteID = m[2]
			}
			a, err := netip.ParseAddr(m[3])
			if err != nil {
				continue
			}
			if m[1] == "local" {
				cur.Local = a.Unmap()
			} else {
				cur.Remote = a.Unmap()
			}
		}
	}
	return out
}
