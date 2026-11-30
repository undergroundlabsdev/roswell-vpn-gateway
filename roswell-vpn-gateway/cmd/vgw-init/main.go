// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// vgw-init turns a minimal Debian 13 install into a Roswell VPN Gateway
// (SPEC §3, INSTALL.md): it examines the machine, places the interfaces,
// creates the gateway's identity and certificates, encrypts swap, hardens
// the machine, has vgwd start at every boot and starts the confirm timer.
// It installs no packages: apt does, from the product package's
// dependencies. Named vgw-convert until D304.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/confirm"
	"roswell-vpn-gateway/internal/initflow"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/preflight"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func usage(w io.Writer) {
	fmt.Fprint(w, `Usage: vgw-init <command>

  check         examine this machine and report; changes nothing
  apply [--yes] examine, show the plan, ask, then convert this machine
  confirm       keep the conversion (within 10 minutes of "apply")
  unit          write vgwd's service again, as this release has it, on a
                converted gateway (run by the package at an upgrade)
  version       print the version
`)
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		usage(errw)
		return 2
	}
	lx := platform.NewLinux()
	ctx := context.Background()
	switch args[0] {
	case "version":
		fmt.Fprintln(out, version)
		return 0
	case "check":
		rep, err := preflight.Run(ctx, lx, lx)
		if err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		printReport(out, rep)
		if !rep.OK() {
			return 1
		}
		return 0
	case "apply":
		fs := flag.NewFlagSet("apply", flag.ContinueOnError)
		fs.SetOutput(errw)
		yes := fs.Bool("yes", false, "do not ask for confirmation")
		timeout := fs.Duration("confirm-timeout", confirm.DefaultTimeout, "time allowed to confirm a first conversion")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *timeout < 30*time.Second {
			fmt.Fprintln(errw, "error: the confirm timeout cannot be under 30 seconds")
			return 2
		}
		if err := apply(ctx, lx, *yes, *timeout, out); err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		return 0
	case "unit":
		// A converted gateway has the service enabled; one that is not has
		// none to replace (D297), or a disabled one an undo left, which
		// must stay disabled: enabling it would count the machine as
		// converted without a confirmation (D306, D308).
		if !lx.EnabledAtBoot() {
			return 0
		}
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		changed, err := lx.StartAtBoot(ctx, filepath.Join(filepath.Dir(self), "vgwd"))
		if err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		if changed {
			fmt.Fprintln(out, "vgwd's service was written again.")
		}
		return 0
	case "confirm":
		// A confirmation after the deadline does not stop the undo: the
		// marker is left for vgwd, which may already be rebooting.
		deadline, pending, perr := confirm.Pending(lx.StateDir)
		if pending && (perr != nil || !time.Now().Before(deadline)) {
			fmt.Fprintln(errw, "Too late: the time ran out and the conversion is being undone.")
			return 1
		}
		if err := confirm.Confirm(lx.StateDir); err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		fmt.Fprintln(out, "Confirmed. The conversion stays.")
		return 0
	}
	usage(errw)
	return 2
}

func printReport(out io.Writer, rep *preflight.Report) {
	for _, f := range rep.Findings {
		mark := "ok  "
		switch {
		case !f.OK:
			mark = "FAIL"
		case f.Warn:
			mark = "warn"
		}
		fmt.Fprintf(out, "[%s] %-22s %s\n", mark, f.Check, f.Detail)
	}
}

// apply converts the machine with the steps the setup wizard runs as well
// (internal/initflow, D305), printing what each did.
func apply(ctx context.Context, lx *platform.Linux, yes bool, timeout time.Duration, out io.Writer) error {
	c, err := initflow.Prepare(ctx, lx)
	if c != nil {
		printReport(out, c.Report)
	}
	if errors.Is(err, initflow.ErrChecks) {
		return errors.New("the checks above failed; nothing was changed")
	}
	if err != nil {
		return err
	}
	c.Timeout = timeout
	m := c.Management
	fmt.Fprintf(out, "\nManagement interface: %s (%s), kept exactly as it is", m.Name, m.MAC)
	var addrs []string
	for _, a := range m.Addrs {
		addrs = append(addrs, a.String())
	}
	fmt.Fprintf(out, "\n  addresses: %s\n", strings.Join(addrs, ", "))
	if len(c.Changes) == 0 {
		fmt.Fprintln(out, "\nNothing to change: the interfaces are already placed.")
	} else {
		fmt.Fprintln(out, "\nPlan:")
		for _, x := range c.Changes {
			fmt.Fprintln(out, "  -", x)
		}
		if !yes && !askYes(out) {
			return errors.New("not confirmed; nothing was changed")
		}
	}
	for _, st := range c.Steps() {
		notes, err := st.Run(ctx)
		if err != nil {
			return fmt.Errorf("%s: %w", st.Name, err)
		}
		fmt.Fprintf(out, "\n%s:\n", st.Name)
		for _, n := range notes {
			fmt.Fprintln(out, "  -", n)
		}
	}
	if id := c.Identity; id != nil {
		fmt.Fprintf(out, "\nGateway UUID:          %s\n", id.UUID)
		fmt.Fprintf(out, "Gateway certificate:   %s (valid until %s)\n", id.GatewayName, id.Gateway.NotAfter.Format("2006-01-02"))
		fmt.Fprintf(out, "ClusterCA fingerprint: %s\n", id.CAFingerprint())
		fmt.Fprintf(out, "Web UI certificate, SHA-256 fingerprint (check it at first login):\n  %s\n", id.WebFingerprint())
	}
	if c.First {
		fmt.Fprintf(out, `
IMPORTANT: confirm within %s (before %s).
  Open a NEW connection to this machine through its management interface
  (%s) and run:   vgw-init confirm
  or log in to the web interface. If neither happens, the conversion is
  undone at that time and the machine reboots into the network
  configuration it had before.
`, initflow.Plain(timeout), c.Deadline.Format("15:04:05"), m.Name)
	}
	fmt.Fprintln(out, "\nDone.")
	return nil
}

// askYes asks on the terminal itself: when the installer is piped into a
// shell, standard input is the pipe (INSTALL §0).
func askYes(out io.Writer) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(out, "No terminal to ask on; run again with --yes to proceed.")
		return false
	}
	defer tty.Close()
	fmt.Fprint(tty, "\nProceed? Type yes: ")
	line, _ := bufio.NewReader(tty).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}
