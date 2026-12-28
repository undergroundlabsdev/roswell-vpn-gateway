// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"regexp"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/control"
)

// The help has the groups of the web menu, in one order (D392): before,
// "Status" held the commands that update, restart and shut down the gateway.
func TestHelpGroups(t *testing.T) {
	var heads []string
	for _, l := range strings.Split(usage, "\n") {
		if l != "" && !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "Usage:") {
			h, _, _ := strings.Cut(l, " (")
			heads = append(heads, h)
		}
	}
	if got, want := strings.Join(heads, ", "), "Configuration, Interfaces, Certificates, Users, Cluster, Status, Monitoring, Maintenance, Troubleshooting"; got != want {
		t.Errorf("the groups of the help: %s\nwant %s", got, want)
	}
	group := func(name string) string {
		_, rest, ok := strings.Cut(usage, "\n"+name)
		if !ok {
			t.Fatalf("no group %s", name)
		}
		body, _, _ := strings.Cut(rest, "\n\n")
		return body
	}
	// Status reads and changes nothing.
	for _, l := range strings.Split(group("Status"), "\n") {
		if strings.HasPrefix(l, "  vgw ") && !strings.HasPrefix(l, "  vgw show ") {
			t.Errorf("the group Status has a command that does not read: %s", l)
		}
	}
	for cmd, name := range map[string]string{"vgw update ": "Maintenance", "vgw system restart": "Maintenance", "vgw restart ike": "Maintenance", "vgw backup ": "Maintenance",
		"vgw bundle import": "Maintenance", "vgw cluster rehome": "Cluster", "vgw cluster release": "Cluster", "vgw show cluster-addresses": "Cluster", "vgw alerts ": "Monitoring",
		"vgw show audit-log": "Monitoring", "vgw show ike-log": "Monitoring", "vgw admin list": "Users", "vgw web certificate": "Certificates", "vgw ping": "Troubleshooting"} {
		if !strings.Contains(group(name), "  "+cmd) {
			t.Errorf("%q is not in the group %s", cmd, name)
		}
	}
	// What an admin reads has no number of a design decision, and fits a
	// window of 100 columns.
	if m := regexp.MustCompile(`\bD[0-9]{2,3}\b`).FindString(usage); m != "" {
		t.Errorf("the help names the decision %s", m)
	}
	// (A command with its options is one line, which can be longer.)
	for _, l := range strings.Split(usage, "\n") {
		if len(l) > 100 && !strings.HasPrefix(l, "  vgw ") {
			t.Errorf("a line of the help has %d columns: %s", len(l), l)
		}
	}
}

// "vgw help <word>" shows the commands that start with that word, and a
// mistake shows them too, after one line that says what was wrong: before,
// each mistake printed the whole help, 160 lines, and no reason.
func TestHelpOfOneWord(t *testing.T) {
	admin := helpOf("admin")
	if !strings.Contains(admin, "  vgw admin list") || !strings.Contains(admin, "  vgw admin key check") || strings.Contains(admin, "vgw pki") || strings.Contains(admin, "vgw cluster") {
		t.Errorf("the help of admin:\n%s", admin)
	}
	// The lines that continue a description come with their command.
	if !strings.Contains(admin, "accepts them again") {
		t.Errorf("the help of admin lacks a line that continues a description:\n%s", admin)
	}
	if got := helpOf("ping"); !strings.Contains(got, "  vgw ping ") || strings.Contains(got, "vgw traceroute") {
		t.Errorf("the help of ping:\n%s", got)
	}
	if helpOf("nothing-of-that-name") != "" {
		t.Error("a word that starts no command has a help")
	}
	said := mistake([]string{"admin", "remove", "alice"})
	lines := strings.Split(strings.TrimRight(said, "\n"), "\n")
	if lines[0] != `vgw: "vgw admin remove alice" is not a command.` || !strings.Contains(said, "  vgw admin delete <name>") || strings.Contains(said, "vgw pki") ||
		lines[len(lines)-1] != "For all commands: vgw help" || len(lines) > 30 {
		t.Errorf("what a mistake says:\n%s", said)
	}
	// A first word that starts no command: the reason, and where the help is.
	if said = mistake([]string{"frobnicate"}); said != "vgw: \"vgw frobnicate\" is not a command.\nFor all commands: vgw help\n" {
		t.Errorf("what an unknown word says: %q", said)
	}
}

// "vgw show <thing>" reads each subject, and what is about the cluster is
// under "cluster", with the name "cluster addresses" (D392). The forms of
// before continue to work.
func TestShowReadsEachSubject(t *testing.T) {
	for typed, means := range map[string]string{
		"show admins":                  "admin list",
		"show certificates":            "pki list",
		"show cluster":                 "cluster",
		"show backup":                  "backup status",
		"show alerts":                  "alerts status",
		"show web-certificate":         "web certificate",
		"show cluster-addresses":       "show failover",
		"cluster release":              "failover release",
		"cluster rehome":               "rehome",
		"cluster rehome 192.0.2.12":    "rehome 192.0.2.12",
		"show status":                  "show status",
		"admin list":                   "admin list",
		"show failover":                "show failover",
		"failover release":             "failover release",
		"rehome fd00::12":              "rehome fd00::12",
		"cluster leave":                "cluster leave",
		"show admins and more":         "show admins and more", // not a command: left for the answer to a mistake
		"show cluster-addresses other": "show cluster-addresses other",
	} {
		if got := strings.Join(aliasOf(strings.Fields(typed)), " "); got != means {
			t.Errorf("%q is read as %q, want %q", typed, got, means)
		}
	}
	for _, want := range []string{"  vgw show cluster-addresses ", "  vgw cluster release ", "  vgw cluster rehome [address]", "  vgw show admins|certificates|cluster|backup|alerts|web-certificate"} {
		if !strings.Contains(usage, want) {
			t.Errorf("the help lacks %q", want)
		}
	}
	// "failover" is the name of no page and no setting: the help does not teach it.
	for _, not := range []string{"vgw show failover", "vgw failover release", "\n  vgw rehome "} {
		if strings.Contains(usage, not) {
			t.Errorf("the help still has %q", not)
		}
	}
}

// "--other" and "--instance <name>" have one meaning in each "vgw show" of
// live state (D392): the other member of the cluster, and only the lines of
// one routing instance. The forms of before stay: "show status other", and
// the name after "show routes".
func TestShowOptions(t *testing.T) {
	for typed, want := range map[string]struct {
		rest     string
		other    bool
		instance string
		why      string
	}{
		"show status":                        {"show status", false, "", ""},
		"show status other":                  {"show status", true, "", ""},
		"show status --other":                {"show status", true, "", ""},
		"show bgp --other":                   {"show bgp", true, "", ""},
		"show bgp --instance vr-01":          {"show bgp", false, "VR-01", ""},
		"show ospf --instance VR-02 --other": {"show ospf", true, "VR-02", ""},
		"show bfd --other --instance VR-01":  {"show bfd", true, "VR-01", ""},
		"show routes VR-01":                  {"show routes", false, "VR-01", ""},
		"show routes --instance out-0001":    {"show routes", false, "OUT-0001", ""},
		// The names that "vgw show ports" prints are accepted too.
		"show routes VR-OUT-0001":        {"show routes", false, "OUT-0001", ""},
		"show routes --instance default": {"show routes", false, "Management", ""},
		"show routes management":         {"show routes", false, "Management", ""},
		"show bgp VR-01 192.0.2.2":       {"show bgp VR-01 192.0.2.2", false, "", ""},
		"show bgp --instance":            {"", false, "", "--instance needs the name of a Virtual Router, an Outside interface, or Management"},
		"show routes --other":            {"", false, "", "\"vgw show routes\" does not have the option --other"},
		"show status --instance VR-01":   {"", false, "", "\"vgw show status\" does not have the option --instance"},
	} {
		rest, other, instance, why := showOptions(strings.Fields(typed))
		if why != want.why || why == "" && (strings.Join(rest, " ") != want.rest || other != want.other || instance != want.instance) {
			t.Errorf("%q: %q, other %v, instance %q, %q", typed, strings.Join(rest, " "), other, instance, why)
		}
	}
}

// The column of the routing instance has one heading, INSTANCE, in each
// list, and a list can be only the lines of one instance.
func TestListsHaveTheColumnInstance(t *testing.T) {
	bgp := []control.Neighbor{{VirtualRouter: "VR-01", Address: "192.0.2.202", RemoteAS: 64501, State: "up", Detail: "Established"}, {VirtualRouter: "VR-02", Address: "192.0.2.206", RemoteAS: 64502, State: "down", Detail: "Idle"}}
	if text := bgpListText(only(bgp, "VR-02", func(n control.Neighbor) string { return n.VirtualRouter })); !strings.HasPrefix(text, "INSTANCE ") || strings.Contains(text, "192.0.2.202") || !strings.Contains(text, "192.0.2.206") {
		t.Errorf("the BGP list of VR-02:\n%s", text)
	}
	for name, head := range map[string]string{"ospf": ospfListHead, "bfd": bfdListHead, "routes": routesListHead} {
		if !strings.HasPrefix(head, "INSTANCE ") {
			t.Errorf("the heading of the %s list: %q", name, head)
		}
	}
}
