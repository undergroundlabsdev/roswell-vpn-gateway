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
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/complete"
	"roswell-vpn-gateway/internal/confirm"
	"roswell-vpn-gateway/internal/initflow"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/osupdate"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/preflight"
	"roswell-vpn-gateway/internal/setup"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usageText = `Usage: vgw-init <command>

  check         examines this machine and gives a report. It changes nothing
  apply [--yes] [--confirm-timeout DURATION]
                examines this machine, shows the plan, asks, then converts
                this machine. It asks for the password of the first account,
                admin. --yes: it asks nothing and makes no account (use
                "vgw admin create" to make one). --confirm-timeout: the time
                limit to confirm the setup (10m)
  confirm       keeps the setup. Do it in the time limit that "apply" gave
  unit          on a converted gateway, writes these items again as this
                release has them: the services of vgwd and the watchdog, the
                settings of SSH and the lines of the encrypted swap (the
                package runs this command at an upgrade)
  update        installs the updates of the operating system that vgwd asked
                for. The service roswell-update.service runs this command.
                To install updates, use "vgw update"
  version       shows the version
`

func usage(w io.Writer) { fmt.Fprint(w, usageText) }

// applyFlags are the options of "apply".
func applyFlags(errw io.Writer) (fs *flag.FlagSet, yes *bool, timeout *time.Duration) {
	fs = flag.NewFlagSet("apply", flag.ContinueOnError)
	fs.SetOutput(errw)
	yes = fs.Bool("yes", false, "ask nothing: no confirmation and no password, so the gateway makes no account")
	timeout = fs.Duration("confirm-timeout", confirm.DefaultTimeout, "time limit to confirm a first conversion")
	return fs, yes, timeout
}

// commandTree is what the shell completes (D337): the commands of the
// usage text, with their options, which are those of the flags (the test
// holds them to it; D355: the text lacked --confirm-timeout).
func commandTree() (*complete.Node, error) {
	return complete.ParseUsage(usageText, "", nil)
}

// isRoot: the tests run as somebody else.
var isRoot = func() bool { return platform.NewLinux().IsRoot() }

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		usage(errw)
		return 2
	}
	lx := platform.NewLinux()
	ctx := context.Background()
	switch args[0] {
	case complete.Arg:
		tree, _ := commandTree()
		complete.Print(out, tree.Complete(args[1:], nil))
		return 0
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
		fs, yes, timeout := applyFlags(errw)
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *timeout < 30*time.Second {
			fmt.Fprintln(errw, "error: the confirm timeout must be 30 seconds or more")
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
		return unit(ctx, lx, lx.StateDir, filepath.Join(filepath.Dir(self), "vgwd"), out, errw)
	case "update":
		// The work of the update service (D374), outside vgwd's profile.
		if !isRoot() {
			fmt.Fprintln(errw, "error: you must be root. To install updates, use: vgw update")
			return 1
		}
		if err := osupdate.Execute(ctx, updateMachine(lx.StateDir)); err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		return 0
	case "confirm":
		// What waits is kept where only root reads: without root it would
		// look like a setup that can no longer be confirmed (D362).
		if !isRoot() {
			fmt.Fprintln(errw, "error: you must be root: sudo vgw-init confirm")
			return 1
		}
		// A confirmation after the deadline does not stop the undo: the
		// marker is left for vgwd, which may already be rebooting.
		deadline, pending, perr := confirm.Pending(lx.StateDir)
		if pending && (perr != nil || !time.Now().Before(deadline)) {
			fmt.Fprintln(errw, "Too late: the time limit is past, and the gateway now undoes the setup.")
			return 1
		}
		if err := confirm.Confirm(lx.StateDir); err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		fmt.Fprintln(out, "Confirmed. The setup stays.")
		return 0
	}
	usage(errw)
	return 2
}

// unitMachine is the platform as unit uses it.
type unitMachine interface {
	StartAtBoot(ctx context.Context, program string) (bool, error)
	KeysOnlySSH(ctx context.Context) ([]string, error)
	EnsureSwap(ctx context.Context, r platform.SwapRecord) (bool, error)
}

// unit writes again what a converted gateway has of this release outside its
// package. The parts do not depend on each other: one that fails is said,
// and the rest goes on (D364).
func unit(ctx context.Context, lx unitMachine, stateDir, vgwd string, out, errw io.Writer) (rc int) {
	wrong := func(a ...any) {
		fmt.Fprintln(errw, append([]any{"error:"}, a...)...)
		rc = 1
	}
	if changed, err := lx.StartAtBoot(ctx, vgwd); err != nil {
		wrong(err)
	} else if changed {
		fmt.Fprintln(out, "The service of vgwd is written again.")
	}
	// SSH by key alone (D362).
	notes, err := lx.KeysOnlySSH(ctx)
	switch {
	case errors.Is(err, platform.ErrSSHHalf):
		wrong(err)
		fmt.Fprintln(errw, "  Before you go, make sure that you can log in over SSH. The console always works.\n"+
			"  Correct the problem above, then run: vgw-init unit")
	case err != nil:
		wrong("SSH did not change, and it does not accept keys alone yet:", err)
		fmt.Fprintln(errw, "  The accounts that logged in over SSH before this upgrade can still do so: the\n"+
			"  gateway's own accounts, with the password and the code.\n"+
			"  Correct the problem above, then run: vgw-init unit")
	}
	for _, n := range notes {
		fmt.Fprintln(errw, "SSH:", n)
	}
	// Swap encrypted before D327 was opened by vgwd; from now on the
	// init system opens it at boot. The swap in use stays as it is.
	st, err := localstate.Load(stateDir)
	if err != nil {
		wrong(err)
		return rc
	}
	for _, r := range st.Swap {
		wrote, err := lx.EnsureSwap(ctx, r)
		if err != nil {
			wrong("swap:", err)
		} else if wrote {
			fmt.Fprintf(out, "Encrypted swap on %s: from now on, systemd opens it at boot.\n", r.Device)
		}
	}
	return rc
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
		return errors.New("the checks above failed. Nothing was changed")
	}
	if err != nil {
		return err
	}
	c.Timeout = timeout
	m := c.Management
	fmt.Fprintf(out, "\nManagement interface: %s (%s), kept with no change", m.Name, m.MAC)
	var addrs []string
	for _, a := range m.Addrs {
		addrs = append(addrs, a.String())
	}
	fmt.Fprintf(out, "\n  addresses: %s\n", strings.Join(addrs, ", "))
	fmt.Fprintln(out, "\nFrom now on, SSH will accept only a public key and no password, for each user of this machine."+
		"\nThe console does not change.")
	if len(c.Changes) == 0 {
		fmt.Fprintln(out, "\nThere is nothing to change: the interfaces are already set up.")
	} else {
		fmt.Fprintln(out, "\nPlan:")
		for _, x := range c.Changes {
			fmt.Fprintln(out, "  -", x)
		}
		if !yes && !askYes(out) {
			return errors.New("not confirmed. Nothing was changed")
		}
	}
	// The first account, before anything is changed (D362). Without a
	// terminal, or with --yes, there is none, and the end says how to make
	// it.
	steps := c.Steps()
	made := false
	if tty, terr := os.OpenFile("/dev/tty", os.O_RDWR, 0); terr == nil && !yes {
		password, err := askFirstPassword(tty)
		tty.Close()
		if err != nil {
			return fmt.Errorf("%w. Nothing was changed", err)
		}
		made = true
		steps = append([]initflow.Step{{Name: "Create the first account, " + accounts.InitialName, Run: func(ctx context.Context) ([]string, error) {
			return []string{"a superuser, for the web interface"}, setup.CreateAdmin(ctx, lx, password)
		}}}, steps...)
	} else if terr == nil {
		tty.Close()
	}
	for _, st := range steps {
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
		fmt.Fprintf(out, "Web interface certificate, SHA-256 fingerprint (compare it at the first login):\n  %s\n", id.WebFingerprint())
	}
	fmt.Fprint(out, closing(c, made))
	fmt.Fprintln(out, "\nThe conversion is complete.")
	return nil
}

// closing says how the gateway is logged in to, how the conversion is
// confirmed, and, when no account was made, the command that makes one.
func closing(c *initflow.Conversion, made bool) string {
	url := "https://<address of " + c.Management.Name + ">/"
	for _, a := range c.Management.Addrs {
		if !a.Addr().IsLinkLocalUnicast() {
			url = "https://" + netip.AddrPortFrom(a.Addr(), 443).String() + "/"
			url = strings.Replace(url, ":443/", "/", 1)
			break
		}
	}
	var b strings.Builder
	if made {
		fmt.Fprintf(&b, "\nThe web interface: %s\n  Log in as %s with the password that you selected.\n", url, accounts.InitialName)
	} else {
		fmt.Fprintf(&b, `
No account was made, so nobody can log in to the web interface yet. Make
the first account here, as root (the command asks for a password):
  vgw admin create %s
Then log in with it at %s
`, accounts.InitialName, url)
	}
	if c.First {
		fmt.Fprintf(&b, `
IMPORTANT: confirm in %s or less (before %s).
  To confirm, log in to the web interface. Or open a NEW SSH connection
  to this machine through its management interface (%s) and run this
  command as root (SSH now accepts a key, not a password):
    vgw-init confirm
  If you do not confirm in time, the gateway undoes the conversion at
  that time. The machine then reboots with its old network configuration.
`, initflow.Plain(c.Timeout), c.Deadline.Format("15:04:05"), c.Management.Name)
	}
	return b.String()
}

// askFirstPassword asks for the password of the first account on the
// terminal itself, as askYes does, and shows nothing of what is typed.
func askFirstPassword(tty *os.File) (string, error) {
	fmt.Fprintf(tty, "\nThe first account of the gateway is %s, a superuser. Select its password.\nYou use it to log in with the web browser. Use at least %d characters. Some\nwords with spaces between them are easy to remember and hard to guess.\n",
		accounts.InitialName, accounts.MinPassword)
	return firstPassword(func(prompt string) (string, error) {
		fmt.Fprint(tty, prompt)
		b, err := term.ReadPassword(int(tty.Fd()))
		fmt.Fprintln(tty)
		return string(b), err
	}, tty)
}

// firstPassword takes a password typed twice, by the wizard's rules.
func firstPassword(read func(prompt string) (string, error), say io.Writer) (string, error) {
	for try := 0; try < 3; try++ {
		a, err := read("Password of " + accounts.InitialName + ": ")
		if err != nil {
			return "", fmt.Errorf("no password was given: %w", err)
		}
		b, err := read("Type it again: ")
		if err != nil {
			return "", fmt.Errorf("no password was given: %w", err)
		}
		if err = setup.Password(a, b); err == nil {
			return a, nil
		}
		fmt.Fprintf(say, "This password is not acceptable: %v.\n", err)
	}
	return "", errors.New("no password was selected")
}

// askYes asks on the terminal itself: when the installer is piped into a
// shell, standard input is the pipe (INSTALL §0).
func askYes(out io.Writer) bool {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(out, "There is no terminal for the question. To continue, run the command again with --yes.")
		return false
	}
	defer tty.Close()
	fmt.Fprint(tty, "\nContinue? Type yes: ")
	line, _ := bufio.NewReader(tty).ReadString('\n')
	return strings.TrimSpace(line) == "yes"
}

// updateMachine is the gateway for the update service: apt's programs run
// with their output kept, and the restart through systemd.
func updateMachine(stateDir string) osupdate.Machine {
	return osupdate.Machine{Root: "/", StateDir: stateDir, Now: time.Now,
		Exec: func(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			cmd.Env = append(os.Environ(), env...)
			cmd.Stdin = nil
			out, err := cmd.CombinedOutput()
			// The journal of the service has it too.
			os.Stdout.Write(out)
			return out, err
		},
		Reboot: func() error { return askRestart(exec.Command("systemctl", rebootArgs...).Run) }}
}

// askRestart asks for the restart in the update window. systemd stops the
// service at once when the machine goes down, with SIGTERM: from here the
// service takes no notice of it, and ends with 0 by itself a moment later,
// so that its journal does not say "Failed with result 'signal'" for a run
// that went well (D386). The run is saved before.
func askRestart(ask func() error) error {
	signal.Ignore(syscall.SIGTERM)
	return ask()
}

// rebootArgs: the restart in the update window is asked for and not waited
// for, so that the update service ends by itself before systemd stops it
// (D386: its journal said "Failed with result 'signal'").
var rebootArgs = []string{"reboot", "--no-block"}
