// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/plain"
)

// Troubleshooting from the console (D261).

// diagUsage are the tools of the group Troubleshooting, and logUsage the
// logs, which the help has in the group Monitoring (D392). The tools and
// the logs are run by the same code, and each takes --other.
const diagUsage = `  vgw ping [--instance NAME] [--source ADDRESS] [--count N] [--size N] [--df] ADDRESS|NAME
  vgw traceroute [--instance NAME] [--source ADDRESS] [--icmp] ADDRESS|NAME
  vgw route-lookup [--instance NAME] [--source ADDRESS] ADDRESS|NAME
                                  NAME: a Virtual Router, an Outside interface, or Management (the
                                  default)
  vgw show arp                    shows the ARP and neighbor discovery table
  vgw show counters               shows the interfaces with their packet counters
  vgw capture --interface LABEL [--filter TEXT] [--packets N] [--seconds N] [--write FILE]
`

const logUsage = `  vgw show ike-log VPN [--all] [--lines N] [--contains TEXT]
                                  shows the IKE log of a VPN Connection. --all: the log of all VPN
                                  Connections of its Outside interface
  vgw show ike-log --interface OUT-nnnn [--lines N] [--contains TEXT]
                                  shows the IKE log of an Outside interface
  vgw show audit-log [--lines N] [--contains TEXT]
                                  shows the logins and what admins did
  vgw show system-log [--lines N] [--contains TEXT]
                                  shows the log of the services of the gateway
`

// diagOptions are the options each tool has, besides --other, which all
// have. Another tool's is refused: it would do nothing (D362).
var diagOptions = map[string][]string{
	"ping":         {"--instance", "--source", "--count", "--size", "--df"},
	"traceroute":   {"--instance", "--source", "--icmp"},
	"route-lookup": {"--instance", "--source"},
	"arp":          {},
	"counters":     {},
	"ike-log":      {"--interface", "--all", "--lines", "--contains"},
	"audit-log":    {"--lines", "--contains"},
	"system-log":   {"--lines", "--contains"},
	"capture":      {"--interface", "--filter", "--packets", "--seconds", "--write"},
}

// instanceName is a routing instance as vgwd knows it, however it was
// typed: "vr-01" is VR-01, as for "vgw show routes" (D362).
func instanceName(s string) string {
	// Also as "vgw show ports" prints it: VR-OUT-0001, default (D392).
	return shownInstance(s)
}

// diagCmd runs one troubleshooting tool; args[0] names it.
func diagCmd(args []string) int {
	bad := func(why string) int {
		fmt.Fprintln(os.Stderr, "vgw:", why)
		// The lines of the tools, or of the logs (D392).
		part := diagUsage
		if len(args) > 0 && strings.HasSuffix(args[0], "-log") {
			part = logUsage
		}
		fmt.Fprint(os.Stderr, "usage:\n"+part+"For all commands: vgw help\n")
		return 2
	}
	q := &control.DiagRequest{Instance: control.DiagManagement}
	write := ""
	which := ""
	var rest []string
	for i := 1; i < len(args); i++ {
		a := args[i]
		value := func() (string, bool) {
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		number := func(into *int) bool {
			v, ok := value()
			if !ok {
				return false
			}
			n, err := strconv.Atoi(v)
			*into = n
			return err == nil && n > 0
		}
		text := func(into *string) bool {
			v, ok := value()
			*into = v
			return ok
		}
		ok := true
		if known, tool := diagOptions[args[0]]; tool && strings.HasPrefix(a, "--") && a != "--other" && !slices.Contains(known, a) {
			return bad(args[0] + " has no option " + a)
		}
		switch a {
		case "--instance":
			ok = text(&q.Instance)
			q.Instance = instanceName(q.Instance)
		case "--source":
			ok = text(&q.Source)
		case "--count":
			ok = number(&q.Count)
		case "--size":
			ok = number(&q.Size)
		case "--df":
			q.NoFragment = true
		case "--icmp":
			q.ICMP = true
		case "--interface":
			ok = text(&q.Interface)
		case "--filter":
			ok = text(&q.Filter)
		case "--packets":
			ok = number(&q.Packets)
		case "--seconds":
			ok = number(&q.Seconds)
		case "--lines":
			ok = number(&q.Lines)
		case "--other":
			which = control.WhichPeer
		case "--all":
			q.All = true
		case "--contains":
			ok = text(&q.Contains)
		case "--write":
			ok = text(&write)
		default:
			if strings.HasPrefix(a, "--") {
				return bad("there is no option " + a)
			}
			rest = append(rest, a)
		}
		if !ok {
			return bad(a + " must have a value")
		}
	}
	one := len(rest) == 1 && rest[0] != ""
	switch args[0] {
	case "ping", "traceroute", "route-lookup":
		if !one {
			return bad("give one address")
		}
		q.Target = rest[0]
		q.Tool = map[string]string{"ping": control.DiagPing, "traceroute": control.DiagTraceroute, "route-lookup": control.DiagRoute}[args[0]]
	case "arp", "counters":
		if len(rest) > 0 {
			return bad("this command takes no name")
		}
		q.Tool = map[string]string{"arp": control.DiagNeighbors, "counters": control.DiagCounters}[args[0]]
	case "ike-log":
		if q.Interface != "" && q.All {
			return bad("use --all with the name of a VPN Connection. --interface already shows all VPN Connections")
		}
		if q.Interface != "" && len(rest) == 0 {
			q.Tool = control.DiagIKELog
			break
		}
		if !one {
			return bad("give one VPN Connection, or an Outside interface with --interface")
		}
		q.Tool, q.VPN = control.DiagIKELog, rest[0]
	case "audit-log", "system-log":
		if len(rest) > 0 {
			return bad("this command takes no name")
		}
		q.Tool = map[string]string{"audit-log": control.DiagAuditLog, "system-log": control.DiagSystemLog}[args[0]]
	case "capture":
		if q.Interface == "" || len(rest) > 0 {
			return bad("give the interface with --interface")
		}
		q.Tool = control.DiagCapture
	default:
		return bad("there is no tool " + args[0])
	}
	resp, rc := call(control.Request{Op: control.OpDiag, Which: which, Diag: q}, 4*time.Minute)
	if resp == nil {
		return rc
	}
	if resp.Error != "" || resp.Diag == nil {
		fmt.Fprintln(os.Stderr, "vgw:", resp.Error)
		return 1
	}
	d := resp.Diag
	label := func(l, dev string) string {
		if l == "" {
			return dev
		}
		return l
	}
	if d.Resolved != "" {
		fmt.Fprintln(os.Stderr, d.Resolved)
	}
	switch q.Tool {
	case control.DiagPing, control.DiagTraceroute, control.DiagIKELog, control.DiagAuditLog, control.DiagSystemLog:
		fmt.Println(plain.Text(d.Output))
	case control.DiagRoute:
		if d.Output != "" {
			fmt.Printf("No route to %s in %s: %s\n", d.Route.Destination, d.Route.Instance, d.Output)
			return 1
		}
		r := d.Route
		via := r.Gateway
		if via == "" {
			via = "on the link"
		}
		fmt.Printf("%s in %s: next hop %s, interface %s", r.Destination, r.Instance, via, label(r.Label, r.Device))
		if r.Source != "" {
			fmt.Printf(", source address %s", r.Source)
		}
		if r.Type != "" {
			fmt.Printf(" (%s)", r.Type)
		}
		fmt.Println()
	case control.DiagNeighbors:
		fmt.Printf("%-40s %-18s %-12s %-14s %s\n", "ADDRESS", "MAC", "INTERFACE", "INSTANCE", "STATE")
		for _, n := range d.Neighbors {
			fmt.Printf("%-40s %-18s %-12s %-14s %s\n", n.Address, n.MAC, label(n.Label, n.Device), n.Instance, n.State)
		}
	case control.DiagCounters:
		fmt.Printf("%-10s %-10s %-8s %5s %12s %14s %8s %8s %12s %14s %8s %8s\n", "INTERFACE", "DEVICE", "STATE", "MTU", "RX PACKETS", "RX BYTES", "RX ERR", "RX DROP", "TX PACKETS", "TX BYTES", "TX ERR", "TX DROP")
		for _, c := range d.Counters {
			fmt.Printf("%-10s %-10s %-8s %5d %12d %14d %8d %8d %12d %14d %8d %8d\n", c.Label, c.Device, c.State, c.MTU,
				c.RxPackets, c.RxBytes, c.RxErrors, c.RxDropped, c.TxPackets, c.TxBytes, c.TxErrors, c.TxDropped)
		}
	case control.DiagCapture:
		if d.Capture == nil {
			return 1
		}
		if d.Capture.Text != "" {
			fmt.Println(plain.Text(d.Capture.Text))
		}
		if d.Capture.More {
			fmt.Printf("(the first %d packets. The file contains all packets)\n", control.DiagTextShown)
		}
		fmt.Fprintln(os.Stderr, d.Capture.Said)
		if write != "" {
			file, rc := call(control.Request{Op: control.OpDiag, Which: which, Diag: &control.DiagRequest{Tool: control.DiagCaptureFile}}, time.Minute)
			if file == nil {
				return rc
			}
			if file.Error != "" {
				fmt.Fprintln(os.Stderr, "vgw:", file.Error)
				return 1
			}
			if err := os.WriteFile(write, file.Data, 0o600); err != nil {
				fmt.Fprintln(os.Stderr, "vgw:", err)
				return 1
			}
			fmt.Fprintf(os.Stderr, "the capture is written to %s (%d bytes)\n", write, len(file.Data))
		}
	}
	return 0
}
