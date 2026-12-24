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
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"roswell-vpn-gateway/internal/cluster"
	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/plain"
	"roswell-vpn-gateway/internal/platform"
)

var version = "dev"

const usage = `Usage: vgw <command>

Interfaces
  vgw show ports                  shows the Ethernet interfaces, their labels and where they are
  vgw label set <label> <device>  gives an interface its label. OUT-nnnn or IN-nnnn: the label takes effect at the next
                                  commit. Mgmt-nn (one more management interface): the label takes effect immediately
  vgw label clear <label>         removes a label from its interface immediately, if the running configuration does not
                                  use the label
  vgw vlan add <device> <number>  makes a VLAN sub-interface on an Ethernet interface. Then give it a label
  vgw vlan delete <device>        deletes a VLAN sub-interface that has no label
  vgw rehome [address]            use it after the management addresses changed. Without an address: it lets the other
                                  member connect from the management network. With an address: it tells where the other
                                  member is now

Alerts
  vgw alerts status|test          the alerts by email and webhook. status: shows the last alerts that this gateway sent.
                                  test: sends a test alert now with the settings of the candidate

Backups and replacement hardware
  vgw backup status|test|run      the scheduled backups. status: shows the key of this gateway and the last backup.
                                  test: does a test. run: makes a backup now
  vgw bundle export <file>        writes this gateway (identity, configuration, accounts, certificates) to an encrypted
                                  file, as a backup
  vgw bundle show <file>          shows what a bundle contains. It changes nothing
  vgw bundle import <file> [--yes]
                                  makes this machine the gateway of a bundle, for replacement hardware or to restore a
                                  backup. It asks before it starts, unless you give --yes

Configuration (change the candidate, then commit it)
  vgw show candidate [--secrets]  shows the candidate configuration. Keys, passwords and secrets show as ********
  vgw show running [--secrets]    shows the running configuration in the same way. --secrets: shows them in clear text
                                  (root only)
  vgw show revisions              shows the configurations that ran before: when they ran, and who committed them
  vgw show revision <id> [--secrets]
                                  shows one of these configurations
  vgw load <file>                 replaces the candidate with a file ("-" reads standard input). For a ********, the
                                  value of the object with that name stays
  vgw load revision <id>          replaces the candidate with a configuration that ran before
  vgw edit                        opens the candidate in $EDITOR, where you can change it
  vgw validate                    makes sure that the candidate is valid
  vgw commit                      makes the candidate the running configuration
  vgw discard                     discards the changes that are not committed
  vgw confirm                     keeps a commit that changed the admin networks. Do it in 5 minutes or less, from a
                                  new SSH session or the console. If you do not, the gateway undoes the commit

Certificates for VPN Connections
  vgw pki list
  vgw pki ca create <name> [--cn <common name>] [--key ecdsa-p384|ecdsa-p256|mldsa65|mldsa87]
                                                          makes a CA of this gateway. Its certificates are trusted.
                                                          The key is ECDSA P-384 if you do not select one. mldsa65
                                                          and mldsa87 are post-quantum keys (ML-DSA, FIPS 204) for
                                                          peers that support ML-DSA. mldsa87 is the level of CNSA 2.0
  vgw pki cert issue <name> --ca <ca> [--cn <cn>] [--san <a,b,...>] [--key ecdsa-p256|ecdsa-p384|mldsa65|mldsa87]
                                                          if you do not select a key, the key is of the type of the
                                                          CA: ECDSA P-256, or the level of the ML-DSA CA (a CA signs
                                                          only its own kind). A VPN Connection with an ML-DSA
                                                          certificate accepts only peers that sign with ML-DSA
  vgw pki cert import <name> <cert.pem> <key.pem>         imports a certificate of this gateway from another CA
  vgw pki cert show <name>                                shows the certificate, to give to a peer
  vgw pki peer import <name> <cert.pem>                   imports the certificate of a peer, to pin it
  vgw pki trust import <name> <ca.pem>                    imports a CA whose certificates are accepted
  vgw pki sign <name> <request.pem> --ca <ca> [--san <a,b,...>]
                                                          signs the certificate request (CSR) of a peer and shows
                                                          the certificate
  vgw pki signed <ca> <serial>                            shows again a certificate that a CA signed ("vgw pki list"
                                                          shows serials)
  vgw pki revoke <ca> <serial>                            puts a certificate that a CA issued on the revocation list
                                                          of that CA
  vgw pki crl import <trusted ca> <crl file>
  vgw pki crl renew <ca>                                  signs the revocation list of a CA again now. The gateway
                                                          also does this before the list expires
  vgw pki cert|peer|ca|trust delete <name>               deletes one that no VPN Connection uses

Web interface (D346: the settings of this gateway only, in its part of the candidate. Commit to use them)
  vgw web certificate             shows the certificates that the web interface shows to browsers, and all warnings
  vgw web certificate set [--classical <name>] [--mldsa <name>]
                                  selects the certificates. --classical: a certificate of the PKI with an ECDSA or RSA
                                  key ("own": the gateway's own certificate, made when the gateway was installed).
                                  --mldsa: a certificate with an ML-DSA key, which only browsers that offer ML-DSA get
                                  ("none": no ML-DSA certificate). The other browsers get the classical certificate.
                                  The browsers that offer ML-DSA get the ML-DSA certificate also if they do not trust
                                  its CA (OpenSSL 3.5 and curl offer ML-DSA by default). Thus, first install the
                                  ML-DSA CA on the machines of the admins

Cluster (two gateways that you manage as one, both in the same management network)
  vgw cluster                     shows the part of this gateway in a cluster, and if the other member answers
  vgw cluster status              does the same
  vgw cluster establish           on the first gateway: waits 15 minutes for a new member (asks for a one-time password)
  vgw cluster join <address> <fingerprint>
                                  on the second gateway: joins the first gateway at its management address. The
                                  fingerprint that "vgw cluster establish" shows on the first gateway identifies it.
                                  Use the same password
  vgw cluster leave               makes this gateway a gateway that is not in a cluster again
  vgw cluster resolve mine|theirs after both members were changed when they were not connected: selects whose
                                  configuration, certificates or accounts stay

Admin accounts (for the web interface)
  vgw admin list
  vgw admin create <name> [--role superuser|admin|operator|read-only|auditor]
  vgw admin password <name>         sets a new password. If failed logins caused the gateway to refuse logins, it
                                    accepts them again
  vgw admin reset-mfa <name>        at the next login, the account sets up a new second factor
  vgw admin delete <name>
  vgw admin allow <name>            lets an admin of a RADIUS or TACACS+ server log in whose name is the same as the
                                    name of another admin, but with a domain
  vgw admin key list [name]         shows the SSH keys of the superusers. SSH accepts a key and no password
  vgw admin key add <name> [file]   lets a superuser log in over SSH with a public key. The key is in the file. If
                                    you do not give a file, type or paste the key, or give it after the name
                                    ("ssh-ed25519 AAAA... name")
  vgw admin key delete <name> <key> deletes a key. Give its number in the list or its fingerprint. The open SSH
                                    sessions of the account stop
  vgw admin key check               shows which superusers have no key, and what to do

Status
  vgw show status                 shows the VPN tunnels for each Outside interface
  vgw show status other           shows the same on the other member of the cluster
  vgw show updates                shows the updates of the operating system that are not installed yet
  vgw show bgp                    shows the BGP neighbors and their state
  vgw show bgp <VR-nn> <neighbor> shows the routes received from and sent to one neighbor
  vgw show ospf                   shows the OSPF neighbors and their state
  vgw show failover               shows the cluster addresses and if this member holds them
  vgw failover release            gives the cluster addresses to the other member
  vgw show bfd                    shows the BFD sessions and their state
  vgw show routes [VR-nn|OUT-nnnn]
                                  shows the routing tables as they are now
  vgw show filter                 shows the active packet filter, with its counters
  vgw show watchdog               shows what the watchdog restarted recently, and what it left for an admin to do
                                  ("show watch" does the same)
  vgw update [--yes]              installs all waiting updates of the operating system now. In a cluster, the
                                  other member installs its updates when this gateway is back and its tunnels are up.
                                  It asks before it starts, unless you give --yes or -y
  vgw update check                refreshes the package lists now, in the background
  vgw system restart [--yes]      restarts this gateway. Its tunnels stop. It asks before it starts, unless you give
                                  --yes or -y
  vgw system shutdown [--yes]     shuts down this gateway. Its tunnels stop. It asks before it starts, unless you give
                                  --yes or -y
  vgw restart ike [OUT-nnnn ...] [--replaced] [--yes]
                                  restarts the IKE daemons: all of them, or those of the given Outside interfaces.
                                  Their tunnels go down and are negotiated again. It asks before it starts, unless you
                                  give --yes or -y. --replaced: only the daemons whose program or libraries an upgrade
                                  changed, as the watchdog reports

Troubleshooting (each command accepts --other: it then runs on the other member of the cluster)
` + diagUsage + `
  vgw version
`

func main() { os.Exit(run(os.Args[1:])) }

// Where vgwd and the API server listen; the tests point them elsewhere.
var (
	controlSocket = func() string { return platform.NewLinux().ControlSocket() }
	apiSocket     = func() string { return platform.NewLinux().APISocket() }
)

func call(req control.Request, timeout time.Duration) (*control.Response, int) {
	if req.By == "" {
		req.By = cliUser()
	}
	resp, err := control.Call(controlSocket(), req, timeout)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return nil, 1
	}
	return resp, 0
}

// finish prints an answer and returns the exit code.
func finish(resp *control.Response, okText string) int {
	// Text from outside may be in it, such as the name in a certificate:
	// root's terminal is sent no control sequence (D363).
	for _, l := range resp.Report {
		fmt.Println(" ", plain.Text(l))
	}
	if resp.Text != "" {
		fmt.Print(plain.Text(resp.Text))
	}
	for _, p := range resp.Problems {
		fmt.Fprintln(os.Stderr, "problem:", plain.Text(p))
	}
	if resp.Error != "" {
		fmt.Fprintln(os.Stderr, "vgw:", plain.Text(resp.Error))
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
	case complete.Arg:
		// The shell's completion (D337); not in the usage text.
		return completeCmd(args[1:], os.Stdout)
	case "version":
		fmt.Println(version)
		return 0
	case "help", "-h", "--help":
		fmt.Print(usage)
		return 0
	case "show":
		// "show" alone: the usage, not a panic (D358; the --secrets line
		// below reads args[1]).
		if len(args) < 2 {
			return bad()
		}
		// The troubleshooting tables take words of their own (D261).
		if len(args) >= 2 && (args[1] == "arp" || args[1] == "counters" || args[1] == "ike-log" || args[1] == "audit-log" || args[1] == "system-log") {
			return diagCmd(args[1:])
		}
		// "show revision <id>" was refused here until D337's test of every
		// command of the usage text found it.
		// --secrets: the configurations in clear text (D355).
		secrets := (args[1] == "running" || args[1] == "candidate") && len(args) == 3 && args[2] == "--secrets" ||
			args[1] == "revision" && len(args) == 4 && args[3] == "--secrets"
		if len(args) != 2 && !(len(args) == 3 && (args[1] == "routes" || args[1] == "revision")) && !(len(args) == 3 && args[1] == "status" && args[2] == "other") && !(len(args) == 4 && args[1] == "bgp") && !secrets {
			return bad()
		}
		if len(args) == 4 && args[1] == "bgp" {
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
				fmt.Println("  The routing daemon has no list of received routes for this neighbor. It keeps the routes that a neighbor sent only if Soft Reconfiguration Inbound is enabled.")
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
				fmt.Println("There is no route.")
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
				fmt.Println("There is no BFD session.")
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
				fmt.Printf("Status of %s (release %s), as it was %d second(s) ago:\n\n%s", resp.Member.Name, resp.Member.Version, resp.Member.Age, plain.Text(resp.Member.Status.Text))
				return 0
			}
		case "updates":
			// The updates and their runs (D374).
			return showUpdates()
		case "filter":
			req = control.Request{Op: control.OpFilter}
		case "watchdog", "watch":
			// "watch": the name of before D341, kept.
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
			fmt.Printf("%s\n\n", map[string]string{"active": "This member is active. It holds the cluster addresses.", "standby": "This member is on standby. It does not hold the cluster addresses.", "idle": "This member does not use the cluster addresses, because it has no other member to move them to.", "": "This member does not use the cluster addresses."}[f.Role])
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
				fmt.Println("No interface uses OSPF.")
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
			// Keys, passwords and secrets as ******** unless asked for
			// (D355); vgw is run by root alone.
			if len(args) > 3 || len(args) == 3 && args[2] != "--secrets" {
				return bad()
			}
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
			if len(args) < 3 || len(args) > 4 || len(args) == 4 && args[3] != "--secrets" {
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
		if req.Op == control.OpShow && resp.Error == "" && !slices.Contains(args, "--secrets") {
			text, err := maskedText(resp)
			if err != nil {
				fmt.Fprintln(os.Stderr, "vgw:", err)
				return 1
			}
			resp.Text = text
		}
		rc = finish(resp, "")
		if resp.Pending && args[1] != "ports" {
			fmt.Fprintln(os.Stderr, "(the candidate is not the same as the running configuration. \"vgw commit\" makes it the running configuration)")
		}
		return rc
	case "bundle":
		yes := len(args) == 4 && args[1] == "import" && args[3] == "--yes"
		if len(args) != 3 && !yes || (args[1] != "export" && args[1] != "import" && args[1] != "show") {
			return bad()
		}
		path, err := filepath.Abs(args[2])
		if err != nil {
			return bad()
		}
		prompt := "Passphrase for the new bundle (at least 12 characters): "
		if args[1] == "show" {
			prompt = "Passphrase of the bundle: "
		}
		if args[1] == "import" {
			fmt.Fprintln(os.Stderr, "This machine replaces its identity, configuration, certificates and admin accounts with those of the gateway that made the bundle. Its VPN tunnels go down.")
			if !yes {
				if !term.IsTerminal(int(os.Stdin.Fd())) {
					fmt.Fprintln(os.Stderr, "vgw: there is no terminal to ask for a confirmation. In a script, give --yes. Nothing was changed.")
					return 1
				}
				fmt.Print("Import the bundle now? [y/N] ")
				if !confirmed(os.Stdin) {
					fmt.Println("Nothing was changed.")
					return 1
				}
			}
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
			return finish(resp, args[2]+" is deleted.")
		}
		return bad()
	case "label":
		switch {
		case len(args) == 4 && args[1] == "set":
			resp, rc := call(control.Request{Op: control.OpLabel, Label: args[2], Device: args[3]}, time.Minute)
			if resp == nil {
				return rc
			}
			return finish(resp, labelSet(args[2], args[3]))
		case len(args) == 3 && args[1] == "clear":
			resp, rc := call(control.Request{Op: control.OpLabel, Label: args[2]}, time.Minute)
			if resp == nil {
				return rc
			}
			return finish(resp, args[2]+" is removed from its interface.")
		}
		return bad()
	case "admin":
		return admin(args[1:])
	case "cluster":
		return clusterCmd(args[1:])
	case "ping", "traceroute", "route-lookup", "capture":
		return diagCmd(args)
	case "update":
		// The updates of the operating system (D374).
		return updateCmd(args[1:])
	case "system":
		// Restart or shut down the gateway (D374).
		return systemCmd(args[1:])
	case "restart":
		// The IKE daemons, at once (D340).
		return restartCmd(args[1:])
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
		fmt.Println("The cluster addresses are released. The other member takes them and starts the Failover tunnels.")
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
			fmt.Printf("This gateway now looks for the other member only at %s. When it reaches the other member, the two members exchange all their addresses.\n", args[1])
		} else {
			fmt.Println("The cluster port now accepts the other member from any address of the management network.")
			fmt.Println("The other member must still have the certificate of the cluster. After this gateway reaches the other member, this opening closes again.")
			fmt.Println("If this gateway must find the other member at a new address, run:  vgw rehome <address>")
		}
		return 0
	case "web":
		if len(args) < 2 || args[1] != "certificate" {
			return bad()
		}
		return webCertCmd(args[2:])
	case "pki":
		req, okText, err := pkiRequest(args[1:])
		switch {
		case errors.Is(err, errUsage):
			return bad()
		case err != nil:
			fmt.Fprintln(os.Stderr, "vgw:", err)
			if pe := (*fs.PathError)(nil); errors.As(err, &pe) {
				return 1
			}
			return 2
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
			return finish(resp, "Revision "+args[2]+" is now the candidate. Examine it with \"vgw show candidate\". Then use \"vgw commit\" or \"vgw discard\".")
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
	case "alerts":
		// The alerts (D375): what this gateway sent, and a test alert.
		if len(args) != 2 || (args[1] != "status" && args[1] != "test") {
			return bad()
		}
		return alertsCmd(args[1])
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
		return finish(resp, "The commit is complete.")
	case "confirm":
		resp, rc := call(control.Request{Op: control.OpConfirm, Since: platform.NewLinux().LoginStart()}, time.Minute)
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
		return finish(resp, "The changes that were not committed are discarded.")
	}
	return bad()
}

// labelSet says when a label that was just given takes effect: that of a
// further management interface at once (D362).
func labelSet(label, device string) string {
	if strings.HasPrefix(label, "Mgmt-") {
		return fmt.Sprintf("%s is now %s. It is in the management network from now on.", device, label)
	}
	return fmt.Sprintf("%s is now %s. It takes effect at the next commit.", device, label)
}

// maskedText is a configuration as vgwd sent it, with every pre-shared
// key, password and secret as the placeholder ******** (config.Redacted),
// as the web interface shows it (D355). "vgw load" and "vgw edit" take the
// placeholder back as the value the object of the same name has.
func maskedText(resp *control.Response) (string, error) {
	c, err := config.ParseFor([]byte(resp.Text), resp.Gateway, resp.GatewayName)
	if err != nil {
		return "", fmt.Errorf("this release cannot read this configuration, so it cannot hide its secrets (%v). --secrets shows the configuration as it is kept", err)
	}
	b, err := c.Redact().Marshal()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func load(data []byte) int {
	rc, _, _ := loadText(data, 0)
	return rc
}

// loadText makes a text the candidate. taken is false when it is not, and
// lives on only where it came from. base is the revision of the candidate
// the text was made from, 0 for a text that replaces whatever there is;
// outdated says that the candidate is another one now (D363).
func loadText(data []byte, base int) (rc int, taken, outdated bool) {
	resp, rc := call(control.Request{Op: control.OpLoad, Text: string(data), Base: base}, time.Minute)
	if resp == nil {
		return rc, false, false
	}
	if resp.Error == "" && len(resp.Problems) > 0 {
		fmt.Fprintln(os.Stderr, "The text is loaded as the candidate. It has problems, so you cannot commit it yet:")
	}
	return finish(resp, "The text is loaded as the candidate and is valid. To commit it, use \"vgw commit\"."), resp.Error == "", resp.Changed
}

func edit() int {
	resp, rc := call(control.Request{Op: control.OpShow, Which: "candidate"}, time.Minute)
	if resp == nil {
		return rc
	}
	if resp.Error != "" {
		return finish(resp, "")
	}
	// Secrets as ********, which the load takes back as they are (D355).
	text, err := maskedText(resp)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return 1
	}
	// The file is readable by root only, and removed, unless it holds the
	// only copy of what the admin wrote.
	f, err := os.CreateTemp("", "vgw-candidate-*.yaml")
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return 1
	}
	keep := false
	defer func() {
		if !keep {
			os.Remove(f.Name())
		}
	}()
	_, err = f.WriteString(text)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return 1
	}
	editor := os.Getenv("EDITOR")
	if editor == "" {
		editor = "nano"
	}
	for {
		cmd := exec.Command(editor, f.Name())
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		err := cmd.Run()
		data, rerr := os.ReadFile(f.Name())
		changed := rerr == nil && string(data) != text
		if err != nil {
			fmt.Fprintf(os.Stderr, "vgw: %s: %v\n", editor, err)
			if keep = changed; keep {
				sayKept(f.Name())
			}
			return 1
		}
		if rerr != nil {
			fmt.Fprintln(os.Stderr, "vgw:", rerr)
			return 1
		}
		if !changed {
			fmt.Println("There is no change.")
			return 0
		}
		rc, taken, outdated := loadText(data, resp.CandidateRevision)
		if taken {
			return rc
		}
		// It could not be read, or nobody answered: what was written is
		// not lost (D362). Editing it again does not help when somebody
		// else changed the candidate: it would undo that (D363).
		if outdated {
			keep = true
			fmt.Fprintf(os.Stderr, "Your text was not loaded. If it is loaded, it will undo that change. Your text is kept in %s. Run \"vgw edit\" again and make your change there. After this, delete the file. It contains all secrets that you typed.\n", f.Name())
			return rc
		}
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Print("Open it in the editor again? [y/N] ")
			if confirmed(os.Stdin) {
				continue
			}
		}
		keep = true
		sayKept(f.Name())
		return rc
	}
}

func sayKept(path string) {
	fmt.Fprintf(os.Stderr, "Nothing was loaded. Your text is kept in %s. Correct it there, then run \"vgw load %s\". After this, delete the file. It contains all secrets that you typed.\n", path, path)
}

// errUsage: a command that is not one of the usage text's.
var errUsage = errors.New("usage")

// pkiRequest turns "vgw pki ..." arguments into a request.
func pkiRequest(a []string) (req control.Request, okText string, err error) {
	req.Op = control.OpPKI
	file := func(path string) string {
		b, ferr := os.ReadFile(path)
		if ferr != nil && err == nil {
			err = ferr
		}
		return string(b)
	}
	// flags after the positional arguments: those the command has, and no
	// other. One that would do nothing is refused (D362).
	command := strings.Join(a[:min(2, len(a))], " ")
	if len(a) > 0 && a[0] == "sign" {
		command = "sign"
	}
	flags := func(rest []string, known ...string) {
		for i := 0; i < len(rest) && err == nil; i += 2 {
			switch {
			case !slices.Contains(known, rest[i]):
				err = fmt.Errorf("\"vgw pki %s\" has no option %s. Its options are %s", command, rest[i], strings.Join(known, ", "))
				return
			case i+1 == len(rest):
				err = fmt.Errorf("%s must have a value", rest[i])
				return
			}
			switch v := rest[i+1]; rest[i] {
			case "--cn":
				req.CN = v
			case "--key":
				req.KeyType = v
			case "--ca":
				req.CA = v
			case "--san":
				req.SANs = strings.Split(v, ",")
			}
		}
		if err == nil && slices.Contains(known, "--ca") && req.CA == "" {
			err = fmt.Errorf("give the CA of this gateway that signs: --ca <ca>")
		}
	}
	switch {
	case len(a) == 1 && a[0] == "list":
		req.Sub = control.PKIList
	case len(a) >= 3 && a[0] == "ca" && a[1] == "create":
		req.Sub, req.Name = control.PKICACreate, a[2]
		okText = "CA " + a[2] + " is created. The certificates that it issues are trusted."
		flags(a[3:], "--cn", "--key")
	case len(a) >= 3 && a[0] == "cert" && a[1] == "issue":
		req.Sub, req.Name = control.PKIIssue, a[2]
		okText = "Certificate " + a[2] + " is issued."
		flags(a[3:], "--ca", "--cn", "--san", "--key")
	case len(a) == 5 && a[0] == "cert" && a[1] == "import":
		req.Sub, req.Name = control.PKIImportCert, a[2]
		req.PEM, req.KeyPEM = file(a[3]), file(a[4])
		okText = "Certificate " + a[2] + " is imported with its key."
	case len(a) == 3 && a[0] == "cert" && a[1] == "show":
		req.Sub, req.Name = control.PKIShow, a[2]
	case len(a) == 3 && a[1] == "delete" && (a[0] == "cert" || a[0] == "peer" || a[0] == "ca" || a[0] == "trust"):
		kind := map[string]string{"cert": control.PKIKindCert, "peer": control.PKIKindPeer, "ca": control.PKIKindCA, "trust": control.PKIKindTrusted}[a[0]]
		what := map[string]string{"cert": "Certificate", "peer": "Peer certificate", "ca": "CA", "trust": "Trusted CA"}[a[0]]
		req.Sub, req.Which, req.Name = control.PKIDelete, kind, a[2]
		okText = what + " " + a[2] + " is deleted."
	case len(a) == 4 && a[0] == "peer" && a[1] == "import":
		req.Sub, req.Name, req.PEM = control.PKIImportPeer, a[2], file(a[3])
		okText = "Peer certificate " + a[2] + " is imported."
	case len(a) == 4 && a[0] == "trust" && a[1] == "import":
		req.Sub, req.Name, req.PEM = control.PKIImportTrust, a[2], file(a[3])
		okText = "CA " + a[2] + " is now trusted."
	// A peer's request signed by a CA of this gateway; what was signed
	// shown again; a certificate revoked (D323).
	case len(a) >= 3 && a[0] == "sign":
		req.Sub, req.Name = control.PKISign, a[1]
		if flags(a[3:], "--ca", "--san"); err == nil {
			req.PEM = file(a[2])
		}
	case len(a) == 3 && a[0] == "signed":
		req.Sub, req.CA, req.Name = control.PKIShow, a[1], a[2]
	case len(a) == 3 && a[0] == "revoke":
		req.Sub, req.CA, req.Name = control.PKIRevoke, a[1], a[2]
		okText = "Certificate " + a[2] + " of CA " + a[1] + " is revoked. From now on, the gateway refuses a peer that shows it."
	case len(a) == 4 && a[0] == "crl" && a[1] == "import":
		req.Sub, req.Name, req.PEM = control.PKIImportCRL, a[2], file(a[3])
		okText = "The revocation list for " + a[2] + " is imported. From now on, the gateway refuses a peer whose certificate is on the list."
	case len(a) == 3 && a[0] == "crl" && a[1] == "renew":
		req.Sub, req.Name = control.PKIRenewCRL, a[2]
	default:
		err = errUsage
	}
	return req, okText, err
}

// local sends an account request to the API server over its socket. Only
// root on the gateway may: the server asks the kernel who is calling.
func local(req map[string]string) (map[string]any, int) {
	out, status, err := localCall(req, time.Minute)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw: cannot connect to the API server. Make sure that vgwd runs and that you are root:", err)
		return nil, 1
	}
	if status != http.StatusOK {
		fmt.Fprintln(os.Stderr, "vgw:", out["message"])
		return nil, 1
	}
	return out, 0
}

// localCall is local's request, with nothing said about how it went.
func localCall(req map[string]string, timeout time.Duration) (map[string]any, int, error) {
	sock := apiSocket()
	client := &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	body, _ := json.Marshal(req)
	resp, err := client.Post("http://api/local/v1/accounts", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out, resp.StatusCode, nil
}

// newPassword asks for a password twice on the terminal, without showing it.
func newPassword() (string, bool) { return askPassword("New password (at least 12 characters): ") }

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
	fmt.Print("Type it again: ")
	b, err := term.ReadPassword(fd)
	fmt.Println()
	if err != nil || string(a) != string(b) {
		fmt.Fprintln(os.Stderr, "vgw: the two entries are not the same")
		return "", false
	}
	return string(a), true
}

// refusals says from where logins to an account are refused now (D361).
func refusals(account map[string]any) []string {
	at := func(v any) string {
		t, err := time.Parse(time.RFC3339, fmt.Sprint(v))
		if err != nil {
			return "soon"
		}
		return t.Local().Format("15:04")
	}
	var out []string
	list, _ := account["refused"].([]any)
	for _, x := range list {
		r, _ := x.(map[string]any)
		from, _ := r["address"].(string)
		if from == "" {
			from = "the gateway itself (sudo)"
		}
		out = append(out, "logins from "+from+" refused until "+at(r["until"]))
	}
	if h, ok := account["held_until"]; ok {
		out = append(out, "logins from new addresses wait until "+at(h))
	}
	return out
}

func admin(a []string) int {
	bad := func() int { fmt.Fprint(os.Stderr, usage); return 2 }
	switch {
	case len(a) >= 2 && a[0] == "key":
		return adminKey(a[1:])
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
			if m["no_password"] == true {
				state = fmt.Sprintf("no password: vgw admin password %v", m["name"])
			} else if r := refusals(m); len(r) > 0 {
				state = strings.Join(r, "; ")
			}
			source := "local"
			if s, _ := m["source"].(string); s != "" {
				source = strings.ToUpper(s)
			}
			fmt.Printf("%-20v %-7s %-12v %-14s %s\n", m["name"], source, m["role"], mfa, state)
		}
		if len(list) == 0 {
			fmt.Println("(there are no accounts. Create the first account with: vgw admin create <name>)")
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
		fmt.Printf("Account %s is created with the role %s. At the first login, the account sets up its second factor.\n", a[1], role)
		if role == "superuser" {
			fmt.Printf("SSH accepts a key and no password. To add a key for SSH, use: vgw admin key add %s\n", a[1])
		}
		return 0
	case len(a) == 2 && a[0] == "password":
		pw, ok := newPassword()
		if !ok {
			return 1
		}
		if out, rc := local(map[string]string{"op": "password", "name": a[1], "password": pw}); out == nil {
			return rc
		}
		fmt.Println("The password is set. The sessions of the account are stopped.")
		return 0
	case len(a) == 2 && (a[0] == "reset-mfa" || a[0] == "delete" || a[0] == "allow"):
		if out, rc := local(map[string]string{"op": a[0], "name": a[1]}); out == nil {
			return rc
		}
		fmt.Println("The operation is complete.")
		return 0
	}
	return bad()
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
			fmt.Println("Cluster mode:   Disabled: this gateway is not in a cluster")
		case cluster.ModeEstablish:
			fmt.Printf("Cluster mode:   Establish: waits for a new member until %s\n", time.Unix(st.Until, 0).Format("15:04:05"))
			fmt.Printf("  Fingerprint:  %s\n", st.Fingerprint)
			for _, a := range st.Me.Addresses {
				fmt.Printf("  On the other gateway, run:  vgw cluster join %s %s\n", a, st.Fingerprint)
			}
		case cluster.ModeNewMember:
			fmt.Printf("Cluster mode:   New Member: joins the gateway at %s\n", st.JoinAddress)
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
					fmt.Printf("                DIFFERENT RELEASES: %s here. Install the same release on both members. Until you\n                do, the older member does not accept a setting that only the newer release knows.\n", version)
				}
			default:
				fmt.Printf("                DOES NOT ANSWER: %s\n", st.PeerDetail)
			}
			fmt.Printf("Configuration:  revision %d here", st.Revision)
			if st.PeerOK {
				fmt.Printf(", %d on the other member\n", st.PeerRevision)
				switch {
				case st.SyncAction == cluster.ActConflict:
					fmt.Println("                BOTH MEMBERS WERE CHANGED when they did not have the same configuration.")
					fmt.Println("                Select the configuration that stays:  vgw cluster resolve mine   or   vgw cluster resolve theirs")
				case st.SyncAction == cluster.ActPush && !strings.HasPrefix(st.SyncResult, "applied"):
					fmt.Printf("                NOT TAKEN by the other member: %s\n", st.SyncResult)
				case st.SyncAction == cluster.ActPush:
					fmt.Printf("                sent to the other member: %s\n", st.SyncResult)
				case st.SyncAction == cluster.ActWait:
					fmt.Println("                the other member is newer. Its configuration arrives in a few seconds")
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
					fmt.Println("                BOTH MEMBERS' CERTIFICATES WERE CHANGED when they did not have the same certificates.")
					fmt.Println("                Say whose stay:  vgw cluster resolve mine   or   vgw cluster resolve theirs")
				case st.PKIAction == cluster.ActPush && !strings.HasPrefix(st.PKIResult, "taken"):
					fmt.Printf("                NOT TAKEN by the other member: %s\n", st.PKIResult)
				case st.PKIAction == cluster.ActPush:
					fmt.Printf("                sent to the other member: %s\n", st.PKIResult)
				case st.PKIAction == cluster.ActWait:
					fmt.Println("                the other member is newer. Its certificates arrive in a few seconds")
				default:
					fmt.Println("                the same on both")
				}
			} else {
				fmt.Println()
			}
			if st.AccountsKnown {
				fmt.Printf("Admin accounts: revision %d here", st.AccountsRevision)
			} else {
				fmt.Print("Admin accounts: not known yet (the web service did not report them yet)")
			}
			if st.PeerOK && st.AccountsAction != "" {
				fmt.Printf(", %d on the other member\n", st.PeerAccountsRevision)
				switch {
				case st.AccountsAction == cluster.ActConflict:
					fmt.Println("                BOTH MEMBERS' ACCOUNTS WERE CHANGED when they did not have the same accounts.")
					fmt.Println("                Say whose stay:  vgw cluster resolve mine   or   vgw cluster resolve theirs")
				case st.AccountsAction == cluster.ActPush && !strings.HasPrefix(st.AccountsResult, "taken"):
					fmt.Printf("                NOT TAKEN by the other member: %s\n", st.AccountsResult)
				case st.AccountsAction == cluster.ActPush:
					fmt.Printf("                sent to the other member: %s\n", st.AccountsResult)
				case st.AccountsAction == cluster.ActWait:
					fmt.Println("                the other member is newer. Its accounts arrive in a few seconds")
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
			fmt.Println("What this gateway has stays. The gateway sends it to the other member now. \"vgw cluster\" shows the result.")
		} else {
			fmt.Println("What the other member has stays. In a few seconds, it replaces what this gateway has. \"vgw cluster\" shows the result.")
		}
		return 0
	case len(a) == 1 && a[0] == "leave":
		if _, _, rc := ask("leave", nil); rc != 0 {
			return rc
		}
		fmt.Println("This gateway is not in a cluster now, and it has a new cluster CA. The other member does not get this information. Run the same command on the other member. If you do not, it continues to trust what this gateway had.")
		return 0
	case len(a) == 2 && a[0] == "join":
		fmt.Fprintln(os.Stderr, "vgw: give the fingerprint of the first gateway after its address. \"vgw cluster establish\" shows the fingerprint on the first gateway:\n  vgw cluster join <address> <fingerprint>")
		return 2
	case (len(a) == 1 && a[0] == "establish") || (len(a) == 3 && a[0] == "join"):
		fmt.Println("Type the same one-time password on both gateways. It is valid for this join only. After the join, it is not valid.")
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
		fmt.Print("The join is in progress")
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
		fmt.Println("\nvgw: the join is not complete yet. Examine \"vgw cluster\" and the log")
		return 1
	}
	fmt.Fprint(os.Stderr, usage)
	return 2
}

// printWatch writes the watchdog's report (D315).
func printWatch(w *control.WatchReport) {
	if !w.Running {
		fmt.Println("The watchdog does not run. Thus, no program restarts a service that stopped or hangs.")
		fmt.Println("Examine: journalctl -u roswell-watchdog.service")
		return
	}
	if len(w.Problems) == 0 {
		fmt.Println("Tasks for an admin: none.")
	} else {
		fmt.Println("Tasks for an admin:")
		for _, p := range w.Problems {
			fmt.Printf("  %s  %s: %s\n", p.Since.Local().Format("2006-01-02 15:04"), p.What, p.Text)
		}
	}
	if len(w.Events) == 0 {
		fmt.Println("Actions of the watchdog in the last day: none.")
		return
	}
	fmt.Println("Actions of the watchdog in the last day, the newest first:")
	for _, e := range w.Events {
		fmt.Printf("  %s  %s %s: %s\n", e.At.Local().Format("2006-01-02 15:04"), e.What, e.Did, e.Why)
	}
}
