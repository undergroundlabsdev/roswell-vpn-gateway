// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/control"
	"roswell-vpn-gateway/internal/osupdate"
	"roswell-vpn-gateway/internal/plain"
)

// Maintenance (D374): the updates of the operating system, and the restart
// and the shut down of the gateway.

// yesFlag takes --yes or -y, the only option of these commands.
func yesFlag(args []string) (yes bool, ok bool) {
	for _, a := range args {
		switch a {
		case "--yes", "-y":
			yes = true
		default:
			return false, false
		}
	}
	return yes, true
}

// updateCmd is "vgw update [--yes]" and "vgw update check".
func updateCmd(args []string) int {
	if len(args) == 1 && args[0] == "check" {
		resp, rc := call(control.Request{Op: control.OpUpdates, Sub: "check"}, time.Minute)
		if resp == nil {
			return rc
		}
		return finish(resp, "\nTo see the result, use \"vgw show updates\" in a few minutes.")
	}
	yes, ok := yesFlag(args)
	if !ok {
		fmt.Fprint(os.Stderr, mistake(append([]string{"update"}, args...)))
		return 2
	}
	if !yes {
		resp, rc := call(control.Request{Op: control.OpUpdates, Sub: "status"}, time.Minute)
		if resp == nil {
			return rc
		}
		if resp.Error != "" || resp.Updates == nil {
			return finish(&control.Response{Error: resp.Error}, "")
		}
		fmt.Print(updateQuestion(resp.Updates))
		if !confirmed(os.Stdin) {
			fmt.Println("Nothing was installed.")
			return 1
		}
	}
	resp, rc := call(control.Request{Op: control.OpUpdates, Sub: "install"}, time.Minute)
	if resp == nil {
		return rc
	}
	return finish(resp, "The update started. To see its progress, use \"vgw show updates\".")
}

// updateQuestion asks before an update.
func updateQuestion(u *control.Updates) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Install %d update(s) on this gateway now? The gateway refreshes the package lists first and then installs all waiting updates.\n", u.Total)
	b.WriteString("An update of strongSwan, OpenSSL or the routing daemon restarts them: tunnels and routing sessions can go down for a short time.\n")
	if u.Peer != nil {
		fmt.Fprintf(&b, "%s installs its updates after this gateway is back and its tunnels are up.\n", u.Peer.Name)
	}
	b.WriteString("Continue? [y/N] ")
	return b.String()
}

// systemCmd is "vgw system restart|shutdown [--yes]".
func systemCmd(args []string) int {
	if len(args) == 0 || (args[0] != "restart" && args[0] != "shutdown") {
		fmt.Fprint(os.Stderr, mistake(append([]string{"system"}, args...)))
		return 2
	}
	yes, ok := yesFlag(args[1:])
	if !ok {
		fmt.Fprint(os.Stderr, mistake(append([]string{"system"}, args...)))
		return 2
	}
	if !yes {
		word := map[string]string{"restart": "Restart", "shutdown": "Shut down"}[args[0]]
		fmt.Printf("%s this gateway now? All tunnels of this gateway stop. In a cluster, the other member takes the cluster addresses.\n", word)
		if args[0] == "shutdown" {
			fmt.Println("To start the gateway again, you must have access to its power or to its virtual machine.")
		}
		fmt.Print("Continue? [y/N] ")
		if !confirmed(os.Stdin) {
			fmt.Println("Nothing was done.")
			return 1
		}
	}
	resp, rc := call(control.Request{Op: control.OpPower, Sub: args[0]}, time.Minute)
	if resp == nil {
		return rc
	}
	if resp.Text != "" && !strings.HasSuffix(resp.Text, "\n") {
		resp.Text += "\n"
	}
	return finish(resp, "")
}

func when(unix int64) string {
	if unix == 0 {
		return "-"
	}
	return time.Unix(unix, 0).Format("2006-01-02 15:04")
}

// showUpdates is "vgw show updates".
func showUpdates() int {
	resp, rc := call(control.Request{Op: control.OpUpdates, Sub: "status"}, time.Minute)
	if resp == nil {
		return rc
	}
	if resp.Error != "" || resp.Updates == nil {
		return finish(&control.Response{Error: resp.Error}, "")
	}
	u := resp.Updates
	switch {
	case u.Checked > 0:
		fmt.Printf("Package lists refreshed: %s\n", when(u.Checked))
	case u.Problem == "" && u.Total == 0:
		fmt.Println("The gateway did not ask for updates yet. It asks a few minutes after it starts, and then once a day.")
	default:
		fmt.Println("Package lists refreshed: never with success")
	}
	if u.Checking {
		fmt.Println("                         The gateway refreshes the lists now.")
	}
	if u.Problem != "" {
		fmt.Println("Problem:                 " + plain.Line(u.Problem))
	}
	fmt.Printf("Not installed:           %d package(s), %d of them security updates\n", u.Total, u.Security)
	if len(u.Packages) > 0 {
		fmt.Println("                         " + plain.Line(strings.Join(u.Packages, " ")))
		fmt.Println("To install them, use: vgw update")
	}
	if u.Reboot {
		fmt.Println("Restart the gateway. An installed update makes a restart necessary.")
	}
	if r := u.Run; r != nil {
		fmt.Printf("Last update:             %s, %s\n", runState(r), when(r.Asked))
		if r.Start > 0 {
			fmt.Printf("                         started %s, ended %s\n", when(r.Start), when(r.End))
		}
		if r.Error != "" {
			fmt.Println("                         " + plain.Line(r.Error))
		}
		if r.Note != "" {
			fmt.Println("                         " + plain.Line(r.Note))
		}
		if len(r.Installed) > 0 {
			fmt.Printf("Installed:               %d package(s)\n", len(r.Installed))
			for _, p := range r.Installed {
				fmt.Println("                         " + plain.Line(p))
			}
		}
		if len(r.Removed) > 0 {
			fmt.Printf("Removed:                 %d package(s) of old kernels\n", len(r.Removed))
			for _, p := range r.Removed {
				fmt.Println("                         " + plain.Line(p))
			}
		}
		if r.Restarted > 0 {
			fmt.Printf("Restarted:               %s, in the update window\n", when(r.Restarted))
		}
		if len(r.Down) > 0 {
			fmt.Println("Not up again yet:        " + plain.Line(strings.Join(r.Down, " ")))
		}
		if r.Phase == osupdate.PhaseFailed && len(r.Output) > 0 {
			fmt.Println("Last lines of apt:")
			for _, l := range r.Output {
				fmt.Println("  " + plain.Line(l))
			}
		}
	}
	if u.Next > 0 {
		fmt.Printf("Next scheduled update:   %s\n", when(u.Next))
	} else {
		fmt.Println("Scheduled updates:       off")
	}
	if u.Note != "" {
		fmt.Println("                         " + plain.Line(u.Note))
	}
	if u.Order != "" {
		fmt.Println("In the cluster:          " + plain.Line(u.Order))
	}
	if p := u.Peer; p != nil && p.Member != nil {
		fmt.Printf("%s: %d update(s) wait, %d of them security updates", plain.Line(p.Name), p.Member.Waiting, p.Member.Security)
		if p.Member.Run != nil {
			fmt.Printf(". Last update: %s, %s", runState(p.Member.Run), when(p.Member.Run.Asked))
		}
		fmt.Println(".")
	}
	return 0
}

// runState says where a run is, in words.
func runState(r *osupdate.Run) string {
	what := "all waiting updates"
	if r.Kind == osupdate.KindSecurity {
		what = "security updates"
	}
	by := r.By
	switch r.Trigger {
	case osupdate.TriggerSchedule:
		by = "the schedule"
	case osupdate.TriggerFollow:
		by = "after " + r.After
	}
	state := map[string]string{
		osupdate.PhaseStarted: "starts", osupdate.PhaseRunning: "installs now", osupdate.PhaseRestarting: "restarts the gateway",
		osupdate.PhaseDone: "done", osupdate.PhaseFailed: "failed",
	}[r.Phase]
	if r.Phase == osupdate.PhaseDone && r.TunnelsUp == 0 && len(r.Before) > 0 && !r.GaveUp {
		state = "done, waits for the tunnels"
	}
	return fmt.Sprintf("%s (%s, %s)", state, what, plain.Line(by))
}
