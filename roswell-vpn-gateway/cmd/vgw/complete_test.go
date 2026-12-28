// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// The shell's completion (D337).

// sockets points vgw at sockets of the test's own, for the test.
func sockets(t *testing.T, ctl, api string) {
	c, a := controlSocket, apiSocket
	controlSocket = func() string { return ctl }
	apiSocket = func() string { return api }
	t.Cleanup(func() { controlSocket, apiSocket = c, a })
}

func tree(t *testing.T) *complete.Node {
	t.Helper()
	n, err := commandTree()
	if err != nil {
		t.Fatal(err) // a placeholder of the usage text with no kind
	}
	return n
}

func TestCompleteWords(t *testing.T) {
	n := tree(t)
	for _, c := range []struct {
		words string // the last one is completed; "|" ends an empty one
		want  string
		files bool
	}{
		{"|", "admin alerts backup bgp bundle capture cluster commit confirm discard edit label load mismatch pki ping restart route-lookup show system traceroute update validate version vlan web", false},
		{"sh", "show", false},
		{"show |", "admins alerts arp audit-log backup bfd bgp candidate certificates changes cluster cluster-addresses counters filter ike-log lldp ospf ports revision revisions routes running status system-log updates watchdog web-certificate", false},
		{"show st", "status", false},
		{"show status |", "--other", false},
		{"pki |", "ca cert crl list peer revoke sign signed trust", false},
		{"pki cert |", "delete import issue show", false},
		{"pki trust |", "delete import", false},
		{"pki cert issue web |", "--ca --cn --key --san", false},
		{"pki cert issue web --ca site-ca --key |", "ecdsa-p256 ecdsa-p384 mldsa65 mldsa87", false},
		{"pki cert issue web --ca site-ca --c", "--cn", false},
		{"pki ca create root |", "--cn --key", false},
		{"pki ca create root --key m", "mldsa65 mldsa87", false},
		{"web |", "certificate", false},
		{"web certificate |", "set", false},
		{"web certificate set |", "--classical --mldsa", false},
		{"pki ca create root --key mldsa6", "mldsa65", false},
		{"pki cert import web |", "", true},
		{"pki cert import web web.pem |", "", true},
		{"pki crl import site-ca |", "", true},
		{"pki sign asa |", "", true},
		{"pki sign asa asa.csr |", "--ca --san", false},
		{"admin |", "allow create delete key list password reset-mfa role", false},
		{"admin key |", "add check delete list", false},
		{"admin key add bob |", "", true},
		{"admin create bob |", "--role", false},
		{"admin create bob --role |", "admin auditor operator read-only superuser", false},
		{"admin create bob --role re", "read-only", false},
		{"cluster |", "establish join leave rehome release resolve status", false},
		{"cluster resolve |", "mine theirs", false},
		{"backup |", "run status test", false},
		{"bundle |", "export import show", false},
		{"bundle import |", "", true},
		{"load |", "revision", true},
		{"load revision |", "", false},
		{"label |", "clear set", false},
		{"vlan add eth1 |", "", false},
		// "failover" and "rehome" still work, but the help and Tab teach "cluster" (D392).
		{"failover |", "", false},
		{"cluster re|", "rehome release resolve", false},
		{"restart |", "ike", false},
		{"restart ike -", "--replaced --yes", false},
		{"restart ike OUT-0001 --yes -", "--replaced", false},
		{"ping |", "--count --df --instance --other --size --source", false},
		{"ping --instance Management --c", "--count", false},
		{"ping 10.0.0.1 |", "--count --df --instance --other --size --source", false},
		{"ping --df 10.0.0.1 --count 3 |", "--instance --other --size --source", false},
		{"traceroute -", "--icmp --instance --other --source", false},
		{"route-lookup |", "--instance --other --source", false},
		{"show ike-log |", "--contains --interface --lines --other", false},
		{"show ike-log site-b |", "--all --contains --lines --other", false},
		{"show ike-log --interface OUT-0001 |", "--contains --lines --other", false},
		{"show audit-log |", "--contains --lines --other", false},
		{"show arp |", "--other", false},
		{"capture |", "--filter --interface --other --packets --seconds --write", false},
		{"capture --interface OUT-0001 --write |", "", true},
		{"capture --interface OUT-0001 --packets |", "", false},
		{"show routes VR-01 |", "", false},
		{"edit |", "", false},
		{"version |", "", false},
		{"nonsense |", "", false},
	} {
		words := strings.Split(strings.ReplaceAll(c.words, "|", ""), " ")
		got := n.Complete(words, nil)
		want := strings.Fields(c.want)
		sort.Strings(want)
		if !slices.Equal(got.Words, want) || got.Files != c.files {
			t.Errorf("%q: got %q files %v, want %q files %v", c.words, got.Words, got.Files, want, c.files)
		}
	}
}

// Every command of the usage text, and no more: the tree is read from the
// text, so this shows the text is read right (a description taken for a
// command would show here).
func TestCompleteCommands(t *testing.T) {
	var got []string
	tree(t).Walk(func(path []string, forms []complete.Form) {
		if len(forms) > 0 {
			got = append(got, strings.Join(path, " "))
		}
	})
	want := []string{
		"admin allow", "admin create", "admin delete", "admin key add", "admin key check", "admin key delete", "admin key list", "admin list", "admin password", "admin reset-mfa", "admin role",
		"bgp refresh", "bgp resend", "bgp reset", "mismatch", "mismatch take-over", "show lldp",
		"alerts status", "alerts test",
		"backup run", "backup status", "backup test",
		"bundle export", "bundle import", "bundle show",
		"capture", "cluster", "cluster establish", "cluster join", "cluster leave", "cluster rehome", "cluster release",
		"cluster resolve mine", "cluster resolve theirs", "cluster status",
		"commit", "confirm", "discard", "edit",
		"label clear", "label set", "load", "load revision",
		"pki ca create", "pki ca delete", "pki cert delete", "pki cert import", "pki cert issue", "pki cert show",
		"pki crl import", "pki crl renew", "pki list", "pki peer delete", "pki peer import", "pki revoke", "pki sign", "pki signed",
		"pki trust delete", "pki trust import",
		"ping", "restart ike", "route-lookup",
		"show admins", "show alerts", "show backup", "show certificates", "show cluster", "show cluster-addresses", "show web-certificate",
		"show arp", "show audit-log", "show bfd", "show bgp", "show candidate", "show changes", "show counters",
		"show filter", "show ike-log", "show ospf", "show ports", "show revision", "show revisions", "show routes",
		"show running", "show status", "show system-log", "show updates", "show watchdog",
		"system restart", "system shutdown", "traceroute", "update", "update check", "validate", "version", "vlan add", "vlan delete", "web certificate", "web certificate set",
	}
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Errorf("commands\n got %q\nwant %q", got, want)
	}
}

// Every command the completion offers, with every option it offers, is
// one that vgw takes: written out with values, none is refused as a
// misuse (exit code 2). vgwd and the API server are not there, so each
// stops where it would ask them.
func TestCompletedCommandsParse(t *testing.T) {
	dir := t.TempDir()
	sockets(t, filepath.Join(dir, "none.sock"), filepath.Join(dir, "none-api.sock"))
	file := filepath.Join(dir, "x.pem")
	if err := os.WriteFile(file, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	sample := func(k complete.Kind, values []string) string {
		switch {
		case len(values) > 0:
			return values[0]
		case k == complete.Files:
			return file
		case k == kOutside:
			return "OUT-0001"
		}
		return "1"
	}
	var lines [][]string
	tree(t).Walk(func(path []string, forms []complete.Form) {
		for _, f := range forms {
			args := append([]string(nil), path...)
			for i, p := range f.Params {
				for _, o := range f.Options {
					if o.After == i {
						args = append(args, optionArgs(o, sample)...)
					}
				}
				args = append(args, sample(p.Kind, p.Values))
			}
			for _, o := range f.Options {
				if o.After >= len(f.Params) {
					args = append(args, optionArgs(o, sample)...)
				}
			}
			lines = append(lines, args)
		}
	})
	stdin, stdout, stderr, wait := os.Stdin, os.Stdout, os.Stderr, keyCheckWait
	os.Stdin, os.Stdout, os.Stderr, keyCheckWait = null, null, null, 0
	defer func() { keyCheckWait = wait }()
	var refused [][]string
	for _, args := range lines {
		if run(args) == 2 {
			refused = append(refused, args)
		}
	}
	bad := run([]string{"show", "nonsense"})
	os.Stdin, os.Stdout, os.Stderr = stdin, stdout, stderr
	for _, args := range refused {
		t.Errorf("refused: vgw %s", strings.Join(args, " "))
	}
	if bad != 2 {
		t.Errorf("a wrong command was not refused: %d", bad)
	}
	if len(lines) < 60 {
		t.Errorf("only %d commands", len(lines))
	}
}

func optionArgs(o complete.Option, sample func(complete.Kind, []string) string) []string {
	if !o.Value {
		return []string{o.Name}
	}
	return []string{o.Name, sample(o.Kind, o.Values)}
}

// fakeGateway answers as vgwd and the API server would, on sockets of
// its own.
func fakeGateway(t *testing.T) {
	t.Helper()
	dir, err := os.MkdirTemp("", "vgwc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	c := &config.Config{SchemaVersion: config.SchemaVersion,
		Interfaces:       []config.Interface{{Label: "OUT-0001"}, {Label: "IN-0001", VirtualRouter: "VR-01"}, {Label: "OUT-0002"}},
		VirtualRouters:   []config.VirtualRouter{{Name: "VR-01", BGP: &config.BGP{ASN: 65001, Neighbors: []config.BGPNeighbor{{Address: "169.254.9.2"}, {Address: "fd00::2"}}}}, {Name: "VR-02"}},
		TunnelInterfaces: []config.TunnelInterface{{ID: 16, VirtualRouter: "VR-01"}},
		VPNConnections:   []config.VPNConnection{{Name: "site-b"}, {Name: "checkpoint"}},
	}
	text, err := c.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "vgwd.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go control.Serve(ln, func(net.Conn) error { return nil }, func(r control.Request) control.Response {
		switch {
		case r.Op == control.OpShow && r.Which == "running":
			return control.Response{OK: true, Text: string(text)}
		case r.Op == control.OpShow && r.Which == "revisions":
			return control.Response{OK: true, History: []control.Revision{{ID: "20261130T110000.000000000Z"}, {ID: "20261101T090000.000000000Z"}}}
		case r.Op == control.OpPorts:
			return control.Response{OK: true, Ports: []control.Port{{Device: "enX1", Label: "OUT-0001"}, {Device: "enX2", Label: "IN-0001"}, {Device: "enX8"}}}
		case r.Op == control.OpPKI && r.Sub == control.PKIList:
			return control.Response{OK: true, PKI: []control.PKIItem{
				{Kind: control.PKIKindCA, Name: "site-ca", Certs: []control.PKIIssued{{Serial: "1F"}, {Serial: "20"}}},
				{Kind: control.PKIKindCert, Name: "gw1"}, {Kind: control.PKIKindPeer, Name: "asa"},
				{Kind: control.PKIKindTrusted, Name: "peer-fw01-ica"}}}
		}
		return control.Response{Error: "not here"}
	})
	api, err := net.Listen("unix", filepath.Join(dir, "api.sock"))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"accounts": []any{map[string]any{"name": "dora"}, map[string]any{"name": "rita"}}})
	})}
	go srv.Serve(api)
	t.Cleanup(func() { srv.Close() })
	sockets(t, filepath.Join(dir, "vgwd.sock"), filepath.Join(dir, "api.sock"))
}

func completed(words string) string {
	var b bytes.Buffer
	completeCmd(strings.Split(strings.ReplaceAll(words, "|", ""), " "), &b)
	return b.String()
}

func TestCompleteGatewayNames(t *testing.T) {
	fakeGateway(t)
	for _, c := range []struct{ words, want string }{
		{"show ike-log |", "site-b checkpoint"},
		{"show ike-log --interface |", "OUT-0001 OUT-0002"},
		{"restart ike |", "OUT-0001 OUT-0002"},
		{"restart ike OUT-0001 |", "OUT-0001 OUT-0002"},
		{"restart ike --yes OUT-0002 |", "OUT-0001 OUT-0002"},
		{"ping --instance |", "Management OUT-0001 OUT-0002 VR-01 VR-02"},
		// The instance is the option --instance in each list (D392).
		{"show routes --instance |", "Management OUT-0001 OUT-0002 VR-01 VR-02"},
		{"show bgp --instance |", "Management OUT-0001 OUT-0002 VR-01 VR-02"},
		{"show bgp |", "VR-01"},
		{"show bgp VR-01 |", "169.254.9.2 fd00::2"},
		{"label clear |", "IN-0001 OUT-0001 OUT-0002"},
		{"label set OUT-0003 |", "enX1 enX2 enX8"},
		{"vlan delete enX|", "enX1 enX2 enX8"},
		{"capture --interface |", "IN-0001 OUT-0001 TUN-0016"},
		{"show revision |", "20261101T090000.000000000Z 20261130T110000.000000000Z"},
		{"load revision 2026113|", "20261130T110000.000000000Z"},
		{"pki cert show |", "gw1"},
		{"pki cert delete |", "gw1"},
		{"pki peer delete |", "asa"},
		{"pki ca delete |", "site-ca"},
		{"pki trust delete |", "peer-fw01-ica"},
		{"pki crl import |", "peer-fw01-ica"},
		{"pki crl renew |", "site-ca"},
		{"pki cert issue web --ca |", "site-ca"},
		{"pki revoke |", "site-ca"},
		{"pki signed site-ca |", "1F 20"},
		{"admin delete |", "dora rita"},
		{"admin reset-mfa r|", "rita"},
		{"admin create |", ""},
	} {
		got := strings.Split(strings.TrimSpace(completed(c.words)), "\n")
		want := strings.Fields(c.want)
		sort.Strings(want)
		if got[0] != "words" || !slices.Equal(got[1:], want) {
			t.Errorf("%q: got %q, want words %q", c.words, got, want)
		}
	}
}

// No vgwd (or one that refuses the user): no names, nothing on standard
// error, at once.
func TestCompleteNoGateway(t *testing.T) {
	dir := t.TempDir()
	sockets(t, filepath.Join(dir, "none.sock"), filepath.Join(dir, "none-api.sock"))
	start := time.Now()
	for _, w := range []string{"show revision |", "admin delete |", "pki cert show |", "show bgp VR-01 |"} {
		if got := completed(w); got != "words\n" {
			t.Errorf("%q: %q", w, got)
		}
	}
	if got := completed("show ike-log |"); got != "words\n--contains\n--interface\n--lines\n--other\n" {
		t.Errorf("ike-log: %q", got)
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Errorf("took %v", d)
	}
}

// A vgwd that takes the question and never answers (held by a commit):
// the completion gives up within completeWait.
func TestCompleteGatewayHangs(t *testing.T) {
	dir, err := os.MkdirTemp("", "vgwc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ln, err := net.Listen("unix", filepath.Join(dir, "vgwd.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	sockets(t, filepath.Join(dir, "vgwd.sock"), filepath.Join(dir, "none-api.sock"))
	wait := completeWait
	completeWait = 300 * time.Millisecond
	t.Cleanup(func() { completeWait = wait })
	start := time.Now()
	got := completed("show ike-log |")
	if d := time.Since(start); d > completeWait+500*time.Millisecond {
		t.Errorf("took %v", d)
	}
	if got != "words\n--contains\n--interface\n--lines\n--other\n" {
		t.Errorf("%q", got)
	}
}
