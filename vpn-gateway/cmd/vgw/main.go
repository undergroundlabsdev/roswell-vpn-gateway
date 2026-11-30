// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// vgw is the gateway's command-line tool. It asks vgwd to do everything:
// it never touches the kernel, strongSwan or the configuration files
// itself.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/platform"
)

var version = "dev"

const usage = `Usage: vgw <command>

Interfaces
  vgw show ports                  the Ethernet interfaces, their labels and where they are
  vgw label set <label> <device>  give an interface its label (OUT-nn or IN-nn)
  vgw rehome [address]           after the management addresses changed: let the other member in from the management network, or say where it is now
  vgw backup status|test|run      the scheduled backups: this gateway's key and last backup, a test, a backup now
  vgw bundle export <file>        write this gateway (identity, configuration, accounts, certificates) to an encrypted file: a backup
  vgw bundle show <file>          say what a bundle holds, without changing anything
  vgw bundle import <file>        make this machine the gateway of a bundle: for replacement hardware, or to restore
  vgw vlan add <device> <number>  make a VLAN sub-interface on an Ethernet interface; it then takes a label
  vgw vlan delete <device>        remove a VLAN sub-interface that has no label
  vgw label clear <label>

Configuration (edit the candidate, then commit it)
  vgw show candidate              the configuration being prepared
  vgw show running                the running configuration
  vgw show revisions              the configurations that ran before: when, and who made them run
  vgw show revision <id>          one of them
  vgw load <file>                 replace the candidate with a file ("-" reads standard input)
  vgw load revision <id>          replace the candidate with a configuration that ran before
  vgw edit                        edit the candidate in $EDITOR
  vgw validate                    check the candidate
  vgw commit                      apply the candidate
  vgw discard                     drop the candidate
  vgw confirm                     keep a commit that changed the admin networks (within 5 minutes,
                                  from a new SSH session or the console; otherwise it is undone)

Certificates for VPN Connections
  vgw pki list
  vgw pki ca create <name> [--cn <common name>]          a CA of this gateway; its certificates are trusted
  vgw pki cert issue <name> --ca <ca> [--cn <cn>] [--san <a,b,...>]
  vgw pki cert import <name> <cert.pem> <key.pem>         this gateway's certificate from another CA
  vgw pki cert show <name>                                the certificate, to give to a peer
  vgw pki peer import <name> <cert.pem>                   a peer's own certificate, to pin
  vgw pki trust import <name> <ca.pem>                    a CA whose certificates are accepted
  vgw pki sign <name> <request.pem> --ca <ca> [--san <a,b,...>]
                                                          sign a peer's request (CSR); prints its certificate
  vgw pki signed <ca> <serial>                            a certificate a CA signed, again ("vgw pki list" shows serials)
  vgw pki revoke <ca> <serial>                            put a certificate a CA issued on its revocation list
  vgw pki crl import <trusted ca> <crl file>
  vgw pki cert|peer|ca|trust delete <name>               remove one that no VPN Connection uses

Cluster (two gateways administered as one; both in the same management network)
  vgw cluster                     this gateway's part in a cluster, and whether the other member answers
  vgw cluster establish           on the first gateway: await a new member for 15 minutes (asks a one-time password)
  vgw cluster join <address> <fingerprint>
                                  on the second gateway: join the first, at its management address, checked by the
                                  fingerprint "vgw cluster establish" shows there (same password)
  vgw cluster leave               back to a gateway by itself
  vgw cluster resolve mine|theirs after both members were changed while apart: whose configuration, certificates or accounts stay

Admin accounts (for the web interface)
  vgw admin list
  vgw admin create <name> [--role superuser|admin|operator|read-only|auditor]
  vgw admin password <name>         set a new password; unlocks the account
  vgw admin reset-mfa <name>        the next login sets a new second factor up
  vgw admin delete <name>

Status
  vgw show status                 the VPN tunnels, per Outside interface
  vgw show status other           the same on the other member of the cluster
  vgw show updates                updates of the operating system that wait to be installed
  vgw show bgp                    the BGP neighbors and their state
  vgw show bgp <VR-nn> <neighbor> the routes received from and sent to one neighbor
  vgw show ospf                   the OSPF neighbors and their state
  vgw show failover               the cluster addresses and whether this member holds them
  vgw failover release            hand the cluster addresses to the other member
  vgw show bfd                    the BFD sessions and their state
  vgw show routes [VR-nn|OUT-nn]  the routing tables as they are now
  vgw show filter                 the active packet filter, with its counters
  vgw show watch                  what the watch restarted lately, and what it left to an admin
` + diagUsage + `  vgw version
`

func main() { os.Exit(run(os.Args[1:])) }

func call(req control.Request, timeout time.Duration) (*control.Response, int) {
	if req.By == "" {
		req.By = cliUser()
	}
	resp, err := control.Call(platform.NewLinux().ControlSocket(), req, timeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return nil, 1
	}
	return resp, 0
}

// finish prints an answer and returns the exit code.
func finish(resp *control.Response, okText string) int {
	for _, l := range resp.Report {
		fmt.Println(" ", l)
	}
	if resp.Text != "" {
		fmt.Print(resp.Text)
	}
	for _, p := range resp.Problems {
		fmt.Fprintln(os.Stderr, "problem:", p)
	}
	if resp.Error != "" {
		fmt.Fprintln(os.Stderr, "vgw:", resp.Error)
		return 1
	}
	if len(resp.Problems) > 0 {
		return 1
	}
	if okText != "" {
		fmt.Println(okText)
	}
	return 0
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	bad := func() int { fmt.Fprint(os.Stderr, usage); return 2 }
	switch args[0] {
	case "version":
		fmt.Println(version)
		return 0
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0
	case "show":
		// The troubleshooting tables take words of their own (D261).
		if len(args) >= 2 && (args[1] == "arp" || args[1] == "counters" || args[1] == "ike-log" || args[1] == "audit-log" || args[1] == "system-log") {
			return diagCmd(args[1:])
		}
		if len(args) != 2 && !(len(args) == 3 && args[1] == "routes") && !(len(args) == 3 && args[1] == "status" && args[2] == "other") && !(len(args) == 4 && args[1] == "bgp") {
			return bad()
		}
		if len(args) == 4 {
			resp, rc := call(control.Request{Op: control.OpBGPRoutes, Name: strings.ToUpper(args[2]), Neighbor: args[3]}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" || resp.BGPRoutes == nil {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			b := resp.BGPRoutes
			num := func(n int) string {
				if n < 0 {
					return "-"
				}
				return strconv.Itoa(n)
			}
			through := func(m string) string {
				if m == "" {
					return "no route map"
				}
				return "route map " + m
			}
			fmt.Printf("Received from %s (%s):\n", b.Neighbor, through(b.RouteMapIn))
			fmt.Printf("  %-28s %-28s %-8s %-8s %-10s %s\n", "NETWORK", "NEXT HOP", "LOCPREF", "METRIC", "RESULT", "AS PATH")
			for _, r := range b.Received {
				result := "received"
				if r.Accepted && r.Best {
					result = "used"
				} else if r.Accepted {
					result = "accepted"
				}
				fmt.Printf("  %-28s %-28s %-8s %-8s %-10s %s\n", r.Prefix, r.NextHop, num(r.LocalPref), num(r.Metric), result, r.ASPath)
			}
			if len(b.Received) == 0 {
				fmt.Println("  nothing")
			}
			if !b.RefusedKnown {
				fmt.Println("  The routing daemon has no list of received routes for this neighbor: it keeps what a neighbor sent only with Soft Reconfiguration Inbound.")
			}
			fmt.Printf("Sent to %s (%s):\n", b.Neighbor, through(b.RouteMapOut))
			fmt.Printf("  %-28s %-8s %s\n", "NETWORK", "METRIC", "AS PATH")
			for _, r := range b.Sent {
				fmt.Printf("  %-28s %-8s %s\n", r.Prefix, num(r.Metric), r.ASPath)
			}
			if len(b.Sent) == 0 {
				fmt.Println("  nothing")
			}
			return 0
		}
		var req control.Request
		switch args[1] {
		case "routes":
			resp, rc := call(control.Request{Op: control.OpRoutes}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			only, shown := "", 0
			if len(args) == 3 {
				only = strings.ToUpper(args[2])
			}
			fmt.Printf("%-10s %-28s %-18s %-36s %-9s %s\n", "TABLE", "DESTINATION", "FROM", "NEXT HOP", "PREF", "AGE")
			for _, r := range resp.Routes {
				if only != "" && r.Instance != only {
					continue
				}
				shown++
				var hops []string
				for _, h := range r.NextHops {
					switch {
					case h.Discard:
						hops = append(hops, "discard")
					case h.Gateway == "":
						hops = append(hops, "on "+h.Interface)
					default:
						hops = append(hops, h.Gateway+" "+h.Interface)
					}
				}
				from := r.Origin
				if !r.Used {
					from += " (unused)"
				}
				fmt.Printf("%-10s %-28s %-18s %-36s %-9s %s\n", r.Instance, r.Destination, from, strings.Join(hops, ", "), fmt.Sprintf("%d/%d", r.Distance, r.Metric), r.Age)
			}
			if shown == 0 {
				fmt.Println("No route.")
			}
			if resp.RoutesMore > 0 {
				fmt.Printf("%d more routes are not shown.\n", resp.RoutesMore)
			}
			return 0
		case "bfd":
			resp, rc := call(control.Request{Op: control.OpStatus}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			if len(resp.BFD) == 0 {
				fmt.Println("No BFD session.")
				return 0
			}
			fmt.Printf("%-10s %-28s %-12s %-8s %-10s %s\n", "ROUTER", "PEER", "INTERFACE", "STATE", "FOR", "SINCE")
			for _, b := range resp.BFD {
				fmt.Printf("%-10s %-28s %-12s %-8s %-10s %s\n", b.VirtualRouter, b.Peer, b.Interface, b.State, strings.Join(b.For, ","), b.Since)
			}
			return 0
		case "ports":
			req = control.Request{Op: control.OpPorts}
		case "status":
			req = control.Request{Op: control.OpStatus}
			// "vgw show status other": the other member of the cluster.
			if len(args) > 2 && args[2] == "other" {
				resp, rc := call(control.Request{Op: control.OpStatus, Which: control.WhichPeer}, time.Minute)
				if resp == nil {
					return rc
				}
				if resp.Error != "" || resp.Member == nil {
					return finish(&control.Response{Error: resp.Error}, "")
				}
				fmt.Printf("Status of %s (release %s), as it was %d second(s) ago:\n\n%s", resp.Member.Name, resp.Member.Version, resp.Member.Age, resp.Member.Status.Text)
				return 0
			}
		case "updates":
			resp, rc := call(control.Request{Op: control.OpOverview}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" || resp.Overview == nil {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			u := resp.Overview.Updates
			if u == nil {
				fmt.Println("Not asked yet: the gateway asks a few minutes after it starts, and then once a day.")
				return 0
			}
			if u.Checked > 0 {
				fmt.Printf("Package lists refreshed: %s\n", time.Unix(u.Checked, 0).Format("2006-01-02 15:04"))
			} else {
				fmt.Println("Package lists refreshed: never with success")
			}
			if u.Problem != "" {
				fmt.Println("Problem:                 " + u.Problem)
			}
			fmt.Printf("Waiting:                 %d package(s), %d of them security updates\n", u.Total, u.Security)
			if len(u.Packages) > 0 {
				fmt.Println("                         " + strings.Join(u.Packages, " "))
				fmt.Println("Install them with: apt upgrade")
			}
			if u.Reboot {
				fmt.Println("An installed update needs a restart of the gateway.")
			}
			return 0
		case "filter":
			req = control.Request{Op: control.OpFilter}
		case "watch":
			resp, rc := call(control.Request{Op: control.OpOverview}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" || resp.Overview == nil || resp.Overview.Watch == nil {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			printWatch(resp.Overview.Watch)
			return 0
		case "failover":
			resp, rc := call(control.Request{Op: control.OpFailover}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" || resp.Failover == nil {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			f := resp.Failover
			if len(f.Addresses) == 0 {
				fmt.Println("No cluster address is configured.")
				return 0
			}
			fmt.Printf("This member is %s.\n\n", map[string]string{"active": "active: it holds the cluster addresses", "standby": "on standby: it does not hold the cluster addresses", "idle": "not using the cluster addresses: it has no other member to move them with", "": "not using the cluster addresses"}[f.Role])
			fmt.Printf("%-10s %s\n", "INTERFACE", "CLUSTER ADDRESS")
			for _, a := range f.Addresses {
				fmt.Printf("%-10s %s\n", a.Interface, a.Address)
			}
			if len(f.Tunnels) > 0 {
				fmt.Printf("\nFailover VPN Connections: %s\n", strings.Join(f.Tunnels, ", "))
			}
			return 0
		case "ospf":
			resp, rc := call(control.Request{Op: control.OpStatus}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			if len(resp.OSPF) == 0 {
				fmt.Println("No interface speaks OSPF.")
				return 0
			}
			fmt.Printf("%-10s %-12s %-5s %-16s %-11s %-10s %s\n", "ROUTER", "INTERFACE", "FOR", "NEIGHBOR", "STATE", "DETAIL", "SINCE")
			for _, n := range resp.OSPF {
				nb := n.Neighbor
				if nb == "" {
					nb = "-"
				}
				fmt.Printf("%-10s %-12s %-5s %-16s %-11s %-10s %s\n", n.VirtualRouter, n.Interface, n.Family, nb, n.State, n.Detail, n.Since)
			}
			return 0
		case "bgp":
			resp, rc := call(control.Request{Op: control.OpStatus}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" {
				return finish(&control.Response{Error: resp.Error}, "")
			}
			if len(resp.BGP) == 0 {
				fmt.Println("No BGP neighbor is configured.")
				return 0
			}
			fmt.Printf("%-10s %-26s %-11s %-11s %-10s %6s %6s\n", "ROUTER", "NEIGHBOR", "REMOTE AS", "STATE", "FOR", "PFXRCD", "PFXSNT")
			for _, n := range resp.BGP {
				fmt.Printf("%-10s %-26s %-11d %-11s %-10s %6d %6d\n", n.VirtualRouter, n.Address, n.RemoteAS, n.State, n.Since, n.Received, n.Sent)
			}
			return 0
		case "running", "candidate":
			req = control.Request{Op: control.OpShow, Which: args[1]}
		case "revisions":
			// The history (D318).
			resp, rc := call(control.Request{Op: control.OpShow, Which: "revisions"}, time.Minute)
			if resp == nil {
				return rc
			}
			if resp.Error != "" {
				return finish(resp, "")
			}
			fmt.Print(historyText(resp, time.Local))
			return 0
		case "revision":
			if len(args) != 3 {
				return bad()
			}
			req = control.Request{Op: control.OpShow, Which: "revision", Name: args[2]}
		default:
			return bad()
		}
		resp, rc := call(req, time.Minute)
		if resp == nil {
			return rc
		}
		rc = finish(resp, "")
		if resp.Pending && args[1] != "ports" {
			fmt.Fprintln(os.Stderr, "(the candidate differs from the running configuration; \"vgw commit\" applies it)")
		}
		return rc
	case "bundle":
		if len(args) != 3 || (args[1] != "export" && args[1] != "import" && args[1] != "show") {
			return bad()
		}
		path, err := filepath.Abs(args[2])
		if err != nil {
			return bad()
		}
		prompt := "Passphrase for the new bundle (12 characters at least): "
		if args[1] == "show" {
			prompt = "Passphrase of the bundle: "
		}
		if args[1] == "import" {
			fmt.Fprintln(os.Stderr, "This machine takes over the identity, configuration, certificates and admin accounts of the gateway the bundle was made on.")
			prompt = "Passphrase of the bundle: "
		}
		pass, ok := askPassword(prompt)
		if !ok {
			return 1
		}
		resp, rc := call(control.Request{Op: control.OpBundle, Sub: args[1], Name: path, Text: pass}, 5*time.Minute)
		if resp == nil {
			return rc
		}
		return finish(resp, "")
	case "vlan":
		switch {
		case len(args) == 4 && args[1] == "add":
			id, err := strconv.Atoi(args[3])
			if err != nil {
				return bad()
			}
			resp, rc := call(control.Request{Op: control.OpVLAN, Sub: "add", Device: args[2], VLAN: id}, time.Minute)
			if resp == nil {
				return rc
			}
			return finish(resp, fmt.Sprintf("%s is VLAN %d on %s. Give it a label with \"vgw label set\".", resp.Device, id, args[2]))
		case len(args) == 3 && args[1] == "delete":
			resp, rc := call(control.Request{Op: control.OpVLAN, Sub: "delete", Device: args[2]}, time.Minute)
			if resp == nil {
				return rc
			}
			return finish(resp, args[2]+" removed.")
		}
		return bad()
	case "label":
		switch {
		case len(args) == 4 && args[1] == "set":
			resp, rc := call(control.Request{Op: control.OpLabel, Label: args[2], Device: args[3]}, time.Minute)
			if resp == nil {
				return rc
			}
			return finish(resp, fmt.Sprintf("%s is now %s. It takes effect at the next commit.", args[3], args[2]))
		case len(args) == 3 && args[1] == "clear":
			resp, rc := call(control.Request{Op: control.OpLabel, Label: args[2]}, time.Minute)
			if resp == nil {
				return rc
			}
			return finish(resp, args[2]+" cleared.")
		}
		return bad()
	case "admin":
		return admin(args[1:])
	case "cluster":
		return clusterCmd(args[1:])
	case "ping", "traceroute", "route-lookup", "capture":
		return diagCmd(args)
	case "failover":
		// Hand the cluster addresses to the other member (D251).
		if len(args) != 2 || args[1] != "release" {
			return bad()
		}
		resp, rc := call(control.Request{Op: control.OpFailoverRelease}, time.Minute)
		if resp == nil {
			return rc
		}
		if resp.Error != "" {
			fmt.Fprintln(os.Stderr, "vgw:", resp.Error)
			return 1
		}
		fmt.Println("Handed over. The other member takes the cluster addresses and starts the Failover tunnels.")
		return 0
	case "rehome":
		// The management addresses changed (SPEC §8.6): without an address
		// the cluster port opens to the management network; with one, that
		// is where the other member is from now on.
		if len(args) > 2 {
			return bad()
		}
		in := map[string]string{}
		if len(args) == 2 {
			in["address"] = args[1]
		}
		b, _ := json.Marshal(in)
		resp, rc := call(control.Request{Op: control.OpCluster, Sub: "rehome", Text: string(b)}, time.Minute)
		if resp == nil {
			return rc
		}
		if resp.Error != "" {
			fmt.Fprintln(os.Stderr, "vgw:", resp.Error)
			return 1
		}
		if len(args) == 2 {
			fmt.Printf("The other member is now looked for at %s only. Once it is reached, the two exchange all their addresses.\n", args[1])
		} else {
			fmt.Println("The cluster port now accepts the other member from any address of the management network.")
			fmt.Println("It still needs the cluster's certificate, and the opening closes by itself once the other member is reached.")
			fmt.Println("If this gateway must find the other at a new address, run:  vgw rehome <address>")
		}
		return 0
	case "pki":
		req, okText, ok := pkiRequest(args[1:])
		if !ok {
			return bad()
		}
		resp, rc := call(req, time.Minute)
		if resp == nil {
			return rc
		}
		return finish(resp, okText)
	case "load":
		if len(args) == 2 && args[1] == "revision" {
			return bad()
		}
		if len(args) == 3 && args[1] == "revision" {
			// A kept revision becomes the candidate; nothing is applied (D318).
			resp, rc := call(control.Request{Op: control.OpLoadRevision, Name: args[2]}, time.Minute)
			if resp == nil {
				return rc
			}
			return finish(resp, "Revision "+args[2]+" is the candidate now. Look at it with \"vgw show candidate\", then \"vgw commit\" or \"vgw discard\".")
		}
		if len(args) != 2 {
			return bad()
		}
		var data []byte
		var err error
		if args[1] == "-" {
			data, err = io.ReadAll(os.Stdin)
		} else {
			data, err = os.ReadFile(args[1])
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "vgw:", err)
			return 1
		}
		return load(data)
	case "edit":
		return edit()
	case "validate":
		resp, rc := call(control.Request{Op: control.OpValidate}, time.Minute)
		if resp == nil {
			return rc
		}
		return finish(resp, "The candidate is valid.")
	case "backup":
		// The scheduled backups (D320): this gateway's key and last backup,
		// a test of the candidate's settings, a backup now.
		if len(args) != 2 || (args[1] != "status" && args[1] != "test" && args[1] != "run") {
			return bad()
		}
		resp, rc := call(control.Request{Op: control.OpBackup, Sub: args[1]}, 6*time.Minute)
		if resp == nil {
			return rc
		}
		if resp.Error != "" {
			return finish(resp, "")
		}
		if resp.Text != "" {
			fmt.Println(resp.Text)
		}
		if resp.Backup != nil {
			fmt.Print(backupText(resp.Backup, time.Local))
		}
		return 0
	case "commit":
		resp, rc := call(control.Request{Op: control.OpCommit}, 4*time.Minute)
		if resp == nil {
			return rc
		}
		return finish(resp, "Committed.")
	case "confirm":
		resp, rc := call(control.Request{Op: control.OpConfirm, Since: sessionStart()}, time.Minute)
		if resp == nil {
			return rc
		}
		if resp.Text != "" {
			resp.Text += "\n"
		}
		return finish(resp, "")
	case "discard":
		resp, rc := call(control.Request{Op: control.OpDiscard}, time.Minute)
		if resp == nil {
			return rc
		}
		return finish(resp, "Candidate dropped.")
	}
	return bad()
}

func load(data []byte) int {
	resp, rc := call(control.Request{Op: control.OpLoad, Text: string(data)}, time.Minute)
	if resp == nil {
		return rc
	}
	if resp.Error == "" && len(resp.Problems) > 0 {
		fmt.Fprintln(os.Stderr, "Loaded as the candidate, but it has problems and cannot be committed yet:")
	}
	return finish(resp, "Loaded as the candidate and valid. \"vgw commit\" applies it.")
}

func edit() int {
	resp, rc := call(control.Request{Op: control.OpShow, Which: "candidate"}, time.Minute)
	if resp == nil {
		return rc
	}
	if resp.Error != "" {
		return finish(resp, "")
	}
	// The file holds pre-shared keys: readable by root only, and removed.
	f, err := os.CreateTemp("", "vgw-candidate-*.yaml")
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return 1
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(resp.Text); err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return 1
	}
	f.Close()
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "nano"
	}
	cmd := exec.Command(editor, f.Name())
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "vgw: %s: %v\n", editor, err)
		return 1
	}
	data, err := os.ReadFile(f.Name())
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return 1
	}
	if string(data) == resp.Text {
		fmt.Println("No change.")
		return 0
	}
	return load(data)
}

// pkiRequest turns "vgw pki ..." arguments into a request.
func pkiRequest(a []string) (req control.Request, okText string, ok bool) {
	req.Op = control.OpPKI
	file := func(path string) (string, bool) {
		b, err := os.ReadFile(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, "vgw:", err)
			return "", false
		}
		return string(b), true
	}
	// flags after the positional arguments: --cn, --ca, --san
	flags := func(rest []string) bool {
		for i := 0; i+1 < len(rest); i += 2 {
			switch rest[i] {
			case "--cn":
				req.CN = rest[i+1]
			case "--ca":
				req.CA = rest[i+1]
			case "--san":
				req.SANs = strings.Split(rest[i+1], ",")
			default:
				return false
			}
		}
		return len(rest)%2 == 0
	}
	switch {
	case len(a) == 1 && a[0] == "list":
		req.Sub = control.PKIList
		return req, "", true
	case len(a) >= 3 && a[0] == "ca" && a[1] == "create":
		req.Sub, req.Name = control.PKICACreate, a[2]
		return req, "CA " + a[2] + " created. Certificates it issues are trusted.", flags(a[3:])
	case len(a) >= 3 && a[0] == "cert" && a[1] == "issue":
		req.Sub, req.Name = control.PKIIssue, a[2]
		ok = flags(a[3:]) && req.CA != ""
		return req, "Certificate " + a[2] + " issued.", ok
	case len(a) == 5 && a[0] == "cert" && a[1] == "import":
		req.Sub, req.Name = control.PKIImportCert, a[2]
		var ok1, ok2 bool
		req.PEM, ok1 = file(a[3])
		req.KeyPEM, ok2 = file(a[4])
		return req, "Certificate " + a[2] + " imported with its key.", ok1 && ok2
	case len(a) == 3 && a[0] == "cert" && a[1] == "show":
		req.Sub, req.Name = control.PKIShow, a[2]
		return req, "", true
	case len(a) == 3 && a[1] == "delete" && (a[0] == "cert" || a[0] == "peer" || a[0] == "ca" || a[0] == "trust"):
		kind := map[string]string{"cert": control.PKIKindCert, "peer": control.PKIKindPeer, "ca": control.PKIKindCA, "trust": control.PKIKindTrusted}[a[0]]
		what := map[string]string{"cert": "Certificate", "peer": "Peer certificate", "ca": "CA", "trust": "Trusted CA"}[a[0]]
		req.Sub, req.Which, req.Name = control.PKIDelete, kind, a[2]
		return req, what + " " + a[2] + " deleted.", true
	case len(a) == 4 && a[0] == "peer" && a[1] == "import":
		req.Sub, req.Name = control.PKIImportPeer, a[2]
		req.PEM, ok = file(a[3])
		return req, "Peer certificate " + a[2] + " imported.", ok
	case len(a) == 4 && a[0] == "trust" && a[1] == "import":
		req.Sub, req.Name = control.PKIImportTrust, a[2]
		req.PEM, ok = file(a[3])
		return req, "CA " + a[2] + " is now trusted.", ok
	// A peer's request signed by a CA of this gateway; what was signed
	// shown again; a certificate revoked (D323).
	case len(a) >= 3 && a[0] == "sign":
		req.Sub, req.Name = control.PKISign, a[1]
		var okf bool
		req.PEM, okf = file(a[2])
		return req, "", okf && flags(a[3:]) && req.CA != ""
	case len(a) == 3 && a[0] == "signed":
		req.Sub, req.CA, req.Name = control.PKIShow, a[1], a[2]
		return req, "", true
	case len(a) == 3 && a[0] == "revoke":
		req.Sub, req.CA, req.Name = control.PKIRevoke, a[1], a[2]
		return req, "Certificate " + a[2] + " of CA " + a[1] + " is revoked: a peer that shows it is refused from now on.", true
	case len(a) == 4 && a[0] == "crl" && a[1] == "import":
		req.Sub, req.Name = control.PKIImportCRL, a[2]
		req.PEM, ok = file(a[3])
		return req, "Revocation list for " + a[2] + " imported. It takes effect at the next commit.", ok
	}
	return req, "", false
}

// local sends an account request to the API server over its socket. Only
// root on the gateway may: the server asks the kernel who is calling.
func local(req map[string]string) (map[string]any, int) {
	sock := platform.NewLinux().APISocket()
	client := &http.Client{Timeout: time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	body, _ := json.Marshal(req)
	resp, err := client.Post("http://api/local/v1/accounts", "application/json", bytes.NewReader(body))
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw: cannot reach the API server (is vgwd running, and are you root?):", err)
		return nil, 1
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "vgw:", out["message"])
		return nil, 1
	}
	return out, 0
}

// newPassword asks for a password twice on the terminal, without showing it.
func newPassword() (string, bool) { return askPassword("New password (12 characters at least): ") }

// askPassword asks for a password twice on the terminal, without showing
// it, under the given prompt.
func askPassword(prompt string) (string, bool) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		// For scripts and tests: one line on standard input.
		b, _ := io.ReadAll(io.LimitReader(os.Stdin, 2048))
		return strings.TrimRight(string(b), "\r\n"), true
	}
	fmt.Print(prompt)
	a, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil {
		return "", false
	}
	fmt.Print("Again: ")
	b, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil || string(a) != string(b) {
		fmt.Fprintln(os.Stderr, "vgw: the two entries differ")
		return "", false
	}
	return string(a), true
}

func admin(a []string) int {
	bad := func() int { fmt.Fprint(os.Stderr, usage); return 2 }
	switch {
	case len(a) == 1 && a[0] == "list":
		out, rc := local(map[string]string{"op": "list"})
		if out == nil {
			return rc
		}
		fmt.Printf("%-20s %-7s %-12s %-14s %s\n", "NAME", "SOURCE", "ROLE", "SECOND FACTOR", "STATE")
		list, _ := out["accounts"].([]any)
		for _, x := range list {
			m, _ := x.(map[string]any)
			mfa, state := "not set up", "ok"
			if m["mfa"] == true {
				mfa = "set up"
			}
			if m["locked"] == true {
				state = "locked"
			}
			source := "local"
			if s, _ := m["source"].(string); s != "" {
				source = strings.ToUpper(s)
			}
			fmt.Printf("%-20v %-7s %-12v %-14s %s\n", m["name"], source, m["role"], mfa, state)
		}
		if len(list) == 0 {
			fmt.Println("(no accounts; create the first with: vgw admin create <name>)")
		}
		return 0
	case len(a) >= 2 && a[0] == "create":
		role := "superuser"
		if len(a) == 4 && a[2] == "--role" {
			role = a[3]
		} else if len(a) != 2 {
			return bad()
		}
		pw, ok := newPassword()
		if !ok {
			return 1
		}
		if out, rc := local(map[string]string{"op": "create", "name": a[1], "role": role, "password": pw}); out == nil {
			return rc
		}
		fmt.Printf("Account %s created with the role %s. The first login sets the second factor up.\n", a[1], role)
		return 0
	case len(a) == 2 && a[0] == "password":
		pw, ok := newPassword()
		if !ok {
			return 1
		}
		if out, rc := local(map[string]string{"op": "password", "name": a[1], "password": pw}); out == nil {
			return rc
		}
		fmt.Println("Password set. The account's sessions were ended.")
		return 0
	case len(a) == 2 && (a[0] == "reset-mfa" || a[0] == "delete"):
		if out, rc := local(map[string]string{"op": a[0], "name": a[1]}); out == nil {
			return rc
		}
		fmt.Println("Done.")
		return 0
	}
	return bad()
}

// sessionStart says when this login began, for "vgw confirm": over SSH
// only a session opened after the commit shows that the gateway can still
// be reached. On the console the answer is 0: the console always can.
func sessionStart() int64 {
	if os.Getenv("SSH_CONNECTION") == "" {
		return 0
	}
	if t := platform.NewLinux().SessionStart(); t != 0 {
		return t
	}
	return 1 // cannot be told: counts as older than any commit
}

// clusterCmd is "vgw cluster ...".
func clusterCmd(a []string) int {
	ask := func(sub string, in any) (*cluster.Status, *cluster.State, int) {
		b, _ := json.Marshal(in)
		resp, rc := call(control.Request{Op: control.OpCluster, Sub: sub, Text: string(b)}, time.Minute)
		if resp == nil {
			return nil, nil, rc
		}
		if resp.Error != "" {
			fmt.Fprintln(os.Stderr, "vgw:", resp.Error)
			return nil, nil, 1
		}
		st, s := &cluster.Status{}, &cluster.State{}
		_ = json.Unmarshal([]byte(resp.Text), st)
		_ = json.Unmarshal([]byte(resp.Text), s)
		return st, s, 0
	}
	show := func(st *cluster.Status) {
		fmt.Printf("This gateway:   %s (%s)\n", st.Me.Name, st.Me.UUID)
		switch st.Mode {
		case cluster.ModeDisabled:
			fmt.Println("Cluster mode:   Disabled: this gateway is by itself")
		case cluster.ModeEstablish:
			fmt.Printf("Cluster mode:   Establish: awaiting a new member until %s\n", time.Unix(st.Until, 0).Format("15:04:05"))
			fmt.Printf("  Fingerprint:  %s\n", st.Fingerprint)
			for _, a := range st.Me.Addresses {
				fmt.Printf("  On the other gateway run:  vgw cluster join %s %s\n", a, st.Fingerprint)
			}
		case cluster.ModeNewMember:
			fmt.Printf("Cluster mode:   New Member: joining %s\n", st.JoinAddress)
		case cluster.ModeClustered:
			fmt.Println("Cluster mode:   Clustered")
			if st.Peer != nil {
				fmt.Printf("Other member:   %s (%s)\n                at %s\n", st.Peer.Name, st.Peer.UUID, strings.Join(st.Peer.Addresses, ", "))
			}
			switch {
			case st.PeerSeen == 0:
				fmt.Println("                not asked yet")
			case st.PeerOK:
				fmt.Printf("                answers, release %s (asked %s ago)\n", st.PeerRelease, time.Since(time.Unix(st.PeerSeen, 0)).Round(time.Second))
				if st.PeerRelease != "" && st.PeerRelease != version {
					fmt.Printf("                DIFFERENT RELEASES: %s here. Install the same on both; until then a\n                setting only the newer one knows is not taken by the other.\n", version)
				}
			default:
				fmt.Printf("                DOES NOT ANSWER: %s\n", st.PeerDetail)
			}
			fmt.Printf("Configuration:  revision %d here", st.Revision)
			if st.PeerOK {
				fmt.Printf(", %d on the other member\n", st.PeerRevision)
				switch {
				case st.SyncAction == cluster.ActConflict:
					fmt.Println("                BOTH MEMBERS WERE CHANGED while they did not hold the same configuration.")
					fmt.Println("                Say which one stays:  vgw cluster resolve mine   or   vgw cluster resolve theirs")
				case st.SyncAction == cluster.ActPush && !strings.HasPrefix(st.SyncResult, "applied"):
					fmt.Printf("                NOT TAKEN by the other member: %s\n", st.SyncResult)
				case st.SyncAction == cluster.ActPush:
					fmt.Printf("                sent to the other member: %s\n", st.SyncResult)
				case st.SyncAction == cluster.ActWait:
					fmt.Println("                the other member is newer; its configuration arrives within a few seconds")
				default:
					fmt.Println("                the same on both")
				}
			} else {
				fmt.Println()
			}
			fmt.Printf("Certificates:   PKI revision %d here", st.PKIRevision)
			if st.PeerOK {
				fmt.Printf(", %d on the other member\n", st.PeerPKIRevision)
				switch {
				case st.PKIAction == cluster.ActConflict:
					fmt.Println("                BOTH MEMBERS' CERTIFICATES WERE CHANGED while they did not hold the same.")
					fmt.Println("                Say whose stay:  vgw cluster resolve mine   or   vgw cluster resolve theirs")
				case st.PKIAction == cluster.ActPush && !strings.HasPrefix(st.PKIResult, "taken"):
					fmt.Printf("                NOT TAKEN by the other member: %s\n", st.PKIResult)
				case st.PKIAction == cluster.ActPush:
					fmt.Printf("                sent to the other member: %s\n", st.PKIResult)
				case st.PKIAction == cluster.ActWait:
					fmt.Println("                the other member is newer; its certificates arrive within a few seconds")
				default:
					fmt.Println("                the same on both")
				}
			} else {
				fmt.Println()
			}
			if st.AccountsKnown {
				fmt.Printf("Admin accounts: revision %d here", st.AccountsRevision)
			} else {
				fmt.Print("Admin accounts: not known yet (the web service has not reported them)")
			}
			if st.PeerOK && st.AccountsAction != "" {
				fmt.Printf(", %d on the other member\n", st.PeerAccountsRevision)
				switch {
				case st.AccountsAction == cluster.ActConflict:
					fmt.Println("                BOTH MEMBERS' ACCOUNTS WERE CHANGED while they did not hold the same.")
					fmt.Println("                Say whose stay:  vgw cluster resolve mine   or   vgw cluster resolve theirs")
				case st.AccountsAction == cluster.ActPush && !strings.HasPrefix(st.AccountsResult, "taken"):
					fmt.Printf("                NOT TAKEN by the other member: %s\n", st.AccountsResult)
				case st.AccountsAction == cluster.ActPush:
					fmt.Printf("                sent to the other member: %s\n", st.AccountsResult)
				case st.AccountsAction == cluster.ActWait:
					fmt.Println("                the other member is newer; its accounts arrive within a few seconds")
				default:
					fmt.Println("                the same on both")
				}
			} else {
				fmt.Println()
			}
		}
		if st.LastError != "" {
			fmt.Println("Last join:      " + st.LastError)
		}
	}
	switch {
	case len(a) == 0 || (len(a) == 1 && a[0] == "status"):
		st, _, rc := ask("status", nil)
		if st == nil {
			return rc
		}
		show(st)
		return 0
	case len(a) == 2 && a[0] == "resolve" && (a[1] == "mine" || a[1] == "theirs"):
		if _, _, rc := ask("resolve", map[string]string{"keep": a[1]}); rc != 0 {
			return rc
		}
		if a[1] == "mine" {
			fmt.Println("What this gateway holds stays. It is sent to the other member now; \"vgw cluster\" shows the result.")
		} else {
			fmt.Println("What the other member holds stays. It replaces this gateway's within a few seconds; \"vgw cluster\" shows the result.")
		}
		return 0
	case len(a) == 1 && a[0] == "leave":
		if _, _, rc := ask("leave", nil); rc != 0 {
			return rc
		}
		fmt.Println("This gateway is by itself again. The other member is not told: run the same there.")
		return 0
	case len(a) == 2 && a[0] == "join":
		fmt.Fprintln(os.Stderr, "vgw: give the first gateway's fingerprint after its address, as \"vgw cluster establish\" shows it there:\n  vgw cluster join <address> <fingerprint>")
		return 2
	case (len(a) == 1 && a[0] == "establish") || (len(a) == 3 && a[0] == "join"):
		fmt.Println("The one-time password is typed on both gateways. It is good for this one join and gone when the join is over.")
		pw, ok := askPassword(fmt.Sprintf("One-time password (%d to %d characters): ", cluster.MinPassword, cluster.MaxPassword))
		if !ok {
			return 1
		}
		in := map[string]string{"password": pw}
		if a[0] == "join" {
			in["address"], in["fingerprint"] = a[1], a[2]
		}
		if _, _, rc := ask(a[0], in); rc != 0 {
			return rc
		}
		if a[0] == "establish" {
			st, _, rc := ask("status", nil)
			if st == nil {
				return rc
			}
			show(st)
			return 0
		}
		// The join runs in the cluster channel's process; wait for its end.
		fmt.Print("Joining")
		for i := 0; i < 60; i++ {
			time.Sleep(time.Second)
			fmt.Print(".")
			st, _, rc := ask("status", nil)
			if st == nil {
				return rc
			}
			if st.Mode == cluster.ModeNewMember {
				continue
			}
			fmt.Println()
			show(st)
			if st.Mode != cluster.ModeClustered {
				return 1
			}
			return 0
		}
		fmt.Println("\nvgw: the join did not come to an end; look at \"vgw cluster\" and the log")
		return 1
	}
	fmt.Fprint(os.Stderr, usage)
	return 2
}

// printWatch writes the watch's report (D315).
func printWatch(w *control.WatchReport) {
	if !w.Running {
		fmt.Println("The watch is not running: nothing restarts a stopped or hung service.")
		fmt.Println("Look at: journalctl -u roswell-watch.service")
		return
	}
	if len(w.Problems) == 0 {
		fmt.Println("Left to an admin: nothing.")
	} else {
		fmt.Println("Left to an admin:")
		for _, p := range w.Problems {
			fmt.Printf("  %s  %s: %s\n", p.Since.Local().Format("2006-01-02 15:04"), p.What, p.Text)
		}
	}
	if len(w.Events) == 0 {
		fmt.Println("Done in the last day: nothing.")
		return
	}
	fmt.Println("Done in the last day, the newest first:")
	for _, e := range w.Events {
		fmt.Printf("  %s  %s %s: %s\n", e.At.Local().Format("2006-01-02 15:04"), e.What, e.Did, e.Why)
	}
}
