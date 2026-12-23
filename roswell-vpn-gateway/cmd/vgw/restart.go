// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/watch"
)

// restartArgs is "vgw restart ike [OUT-nnnn ...] [--replaced] [--yes]".
type restartArgs struct {
	outsides []string // none: every one
	replaced bool     // only the daemons whose files an upgrade changed
	yes      bool     // no question
}

var reOutside = regexp.MustCompile(`^OUT-[0-9]{4}$`)

func parseRestart(args []string) (restartArgs, error) {
	var r restartArgs
	if len(args) == 0 || args[0] != "ike" {
		return r, errors.New("usage: vgw restart ike [OUT-nnnn ...] [--replaced] [--yes]")
	}
	seen := map[string]bool{}
	for _, a := range args[1:] {
		switch {
		case a == "--yes" || a == "-y":
			r.yes = true
		case a == "--replaced":
			r.replaced = true
		case reOutside.MatchString(strings.ToUpper(a)):
			if out := strings.ToUpper(a); !seen[out] {
				seen[out] = true
				r.outsides = append(r.outsides, out)
			}
		default:
			return r, fmt.Errorf("%q is not an Outside interface (for example, OUT-0001), --replaced or --yes", a)
		}
	}
	return r, nil
}

// replacedIKE lists the Outside interfaces whose IKE daemon runs other
// content than the disk now holds for its program or a library, with that
// file: the watchdog's test (D340), each running copy read through the
// process (vgw runs as root). Below root, "/" on a gateway. A reinstall of
// the same content is no reason.
func replacedIKE(root string) map[string]string {
	out := map[string]string{}
	var h watch.Hasher
	for _, p := range watch.Procs(root) {
		o := watch.IKEOutside(p.Unit)
		if o == "" || out[o] != "" {
			continue
		}
		if f, differs := watch.Differs(root, p.PID, &h); differs {
			out[o] = f.Path
		}
	}
	return out
}

// restartQuestion is what is asked before the restart: what it does to
// the tunnels, by Outside interface when the status says which.
func restartQuestion(outsides []string, tunnels []control.Tunnel) string {
	which := "every IKE daemon (each Outside interface with a VPN Connection)"
	if len(outsides) == 1 {
		which = "the IKE daemon of " + outsides[0]
	} else if len(outsides) > 1 {
		which = "the IKE daemons of " + strings.Join(outsides, ", ")
	}
	want := map[string]bool{}
	for _, o := range outsides {
		want[o] = true
	}
	var names []string
	for _, t := range tunnels {
		ref, ok := config.ParseInterface(t.Outside)
		if ok && (len(outsides) == 0 || want[ref.Parent()]) {
			names = append(names, t.Name)
		}
	}
	sort.Strings(names)
	their, daemons := "Their", "the new daemons"
	if len(outsides) == 1 {
		their, daemons = "Its", "the new daemon"
	}
	what := their + " VPN tunnels go down"
	if len(names) > 0 {
		what = fmt.Sprintf("%s VPN Connections (%d: %s) go down", their, len(names), strings.Join(names, ", "))
	}
	return "This restarts " + which + ". " + what +
		" and are negotiated again. vgwd loads them into " + daemons + ". Restart now? [y/N] "
}

// confirmed reads the answer to the question: y or yes.
func confirmed(in io.Reader) bool {
	line, _ := bufio.NewReader(in).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// restartCmd is "vgw restart ike" (D340): vgwd restarts the IKE daemons
// and loads their VPN Connections again. --replaced restarts only those
// that run a file an upgrade replaced (strongSwan, OpenSSL): what the
// package's trigger runs after such an upgrade, and what the watchdog
// leaves to an admin when its own restart is held off.
func restartCmd(args []string) int {
	r, err := parseRestart(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vgw:", err)
		return 2
	}
	outsides := r.outsides
	if r.replaced {
		stale := replacedIKE("/")
		var keep []string
		for o := range stale {
			if len(outsides) == 0 || contains(outsides, o) {
				keep = append(keep, o)
			}
		}
		sort.Strings(keep)
		if len(keep) == 0 {
			fmt.Println("No IKE daemon runs a file that an upgrade replaced. There is nothing to restart.")
			return 0
		}
		for _, o := range keep {
			fmt.Printf("The IKE daemon of %s runs a copy of %s that an upgrade changed.\n", o, stale[o])
		}
		outsides = keep
	}
	if !r.yes {
		var tunnels []control.Tunnel
		if resp, _ := call(control.Request{Op: control.OpStatus}, time.Minute); resp != nil {
			tunnels = resp.Tunnels
		}
		fmt.Print(restartQuestion(outsides, tunnels))
		if !confirmed(os.Stdin) {
			fmt.Println("Nothing was restarted.")
			return 1
		}
	}
	resp, rc := call(restartRequest(outsides), 5*time.Minute)
	if resp == nil {
		return rc
	}
	return finish(resp, "The IKE daemons are restarted. They negotiate the tunnels again now. To see the tunnels, use \"vgw show status\".")
}

// restartRequest is what vgwd is asked: OpRestart of the IKE daemons of
// these Outside interfaces, or of all.
func restartRequest(outsides []string) control.Request {
	return control.Request{Op: control.OpRestart, Sub: control.RestartIKE, Name: strings.Join(outsides, " ")}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
