// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package initflow is the conversion of a Debian install into a gateway
// (SPEC §3): the checks, the plan and the steps that carry it out. vgw-init
// runs it from the command line and the setup wizard, vgw-setup, from its
// screens (D305); both see the same checks, the same plan and the same
// steps, in words.
package initflow

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"roswell-vpn-gateway/internal/confirm"
	"roswell-vpn-gateway/internal/identity"
	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/netif"
	"roswell-vpn-gateway/internal/platform"
	"roswell-vpn-gateway/internal/preflight"
)

// ErrChecks means a check failed; the report says which.
var ErrChecks = errors.New("the checks failed. Nothing was changed")

// ErrConverted means that the machine is a gateway already. The steps are
// for a machine that is not: the ports would be set aside as unused, and
// the running vgwd would not put them back (D362).
var ErrConverted = errors.New("this machine is a Roswell VPN Gateway already. Nothing was changed")

// Conversion is one run: what was found, what will be done, and, as the
// steps run, what came of them.
type Conversion struct {
	lx *platform.Linux
	// Report is the pre-flight's.
	Report *preflight.Report
	// First is true while the conversion is not finished and confirmed
	// (NeedsConfirm): only then is the confirm timer started.
	First bool
	// fresh: no local state yet, so the management interface is recorded.
	fresh bool
	// Management is the management interface as it is now.
	Management platform.Port
	// Changes lists what the plan changes, in words; empty when the ports
	// are placed already.
	Changes []string
	// Timeout is the time allowed to confirm a first conversion.
	Timeout time.Duration
	// Program is the directory of the product's programs (vgwd beside
	// vgw-init); the running program's own when empty.
	Program string

	// Identity is set by the step that makes it.
	Identity *identity.Identity
	// Deadline is set when the confirm timer starts.
	Deadline time.Time

	state *localstate.State
	plan  *netif.Plan
}

// Prepare runs the checks and makes the plan. Nothing is changed. With
// failed checks it returns the conversion, for its report, and ErrChecks.
func Prepare(ctx context.Context, lx *platform.Linux) (*Conversion, error) {
	if lx.EnabledAtBoot() {
		return nil, ErrConverted
	}
	rep, err := preflight.Run(ctx, lx, lx)
	if err != nil {
		return nil, err
	}
	c := &Conversion{lx: lx, Report: rep, Timeout: confirm.DefaultTimeout}
	if !rep.OK() {
		return c, ErrChecks
	}
	// A machine converted before keeps the management interface recorded
	// then; a first run records the one interface with link up.
	st, err := localstate.Load(lx.StateDir)
	c.fresh = errors.Is(err, localstate.ErrNotConverted)
	if err != nil && !c.fresh {
		return c, err
	}
	_, pending, _ := confirm.Pending(lx.StateDir)
	c.First = NeedsConfirm(c.fresh, pending, lx.EnabledAtBoot())
	if c.fresh {
		st = &localstate.State{Labels: map[string]localstate.Assignment{}}
		st.Labels[localstate.MgmtLabel] = localstate.Assignment{Device: rep.Management.Name, MAC: rep.Management.MAC}
	}
	mgmt, ok := st.Management()
	if !ok {
		return c, errors.New("the local state has no management interface")
	}
	if mgmt.Device != rep.Management.Name {
		return c, fmt.Errorf("the recorded management interface is %s, but the interface with link up is %s. Nothing was changed",
			mgmt.Device, rep.Management.Name)
	}
	plan, err := netif.MakePlan(ctx, lx, mgmt, nil)
	if err != nil {
		return c, err
	}
	c.state, c.plan, c.Management, c.Changes = st, plan, plan.Management, plan.Changes()
	return c, nil
}

// NeedsConfirm decides whether a run must be confirmed: on a machine never
// converted, while a confirmation waits, and while vgwd is not enabled at
// boot, which is the last step of a conversion carried out to its end. A
// run after one that failed half way therefore starts the timer again,
// although the local state was saved before the failure (D306).
func NeedsConfirm(fresh, pending, enabled bool) bool {
	return fresh || pending || !enabled
}

// Done reports whether the machine is converted to the end and confirmed:
// nothing is left for the setup wizard to do (D306, D308).
func Done(lx *platform.Linux) bool {
	if _, err := localstate.Load(lx.StateDir); err != nil {
		return false
	}
	_, pending, _ := confirm.Pending(lx.StateDir)
	return !NeedsConfirm(false, pending, lx.EnabledAtBoot())
}

// Step is one part of the conversion. Run returns what it did, in words.
type Step struct {
	Name string
	Run  func(context.Context) ([]string, error)
}

// Steps are the conversion's, in order; each stops the run when it fails.
// Prepare must have succeeded.
func (c *Conversion) Steps() []Step {
	return []Step{
		{"Place the ports", c.place},
		{"Create the gateway's identity and certificates", c.identity},
		{"Encrypt the swap space", c.swap},
		{"Harden the system", c.harden},
		{"Start the confirmation timer", c.arm},
		// After the timer: what it undoes must not be without it.
		{"Set SSH to accept keys only", c.ssh},
		{"Start the gateway at every boot", c.atBoot},
		{"Start the gateway", c.start},
	}
}

func (c *Conversion) place(ctx context.Context) ([]string, error) {
	if c.fresh {
		if err := localstate.Save(c.lx.StateDir, c.state); err != nil {
			return nil, fmt.Errorf("record the management interface: %w", err)
		}
	}
	if err := c.plan.Apply(ctx, c.lx); err != nil {
		return nil, err
	}
	if len(c.Changes) == 0 {
		return []string{"the ports were placed already"}, nil
	}
	return c.Changes, nil
}

// identity makes the gateway UUID, ClusterCA, gateway certificate and web
// UI certificate (INSTALL §4). A re-run finds them and creates nothing.
func (c *Conversion) identity(context.Context) ([]string, error) {
	// The host name and full name as setup set them (D355).
	name, fqdn := c.lx.HostNames()
	// The addresses vgwd keeps the certificate to (D355), so that it does
	// not make it again at its first start.
	addrs := c.lx.StableAddrs(c.Management.Name)
	if len(addrs) == 0 {
		for _, a := range c.Management.Addrs {
			addrs = append(addrs, a.Addr())
		}
	}
	id, err := identity.Ensure(c.lx.StateDir, identity.Host{Name: name, FQDN: fqdn, Addrs: addrs}, time.Now())
	if err != nil {
		return nil, fmt.Errorf("gateway identity: %w", err)
	}
	c.Identity = id
	notes := []string{}
	for _, x := range id.Created {
		notes = append(notes, "created "+x)
	}
	if len(notes) == 0 {
		notes = append(notes, "the identity exists already")
	}
	return notes, nil
}

// swap encrypts every swap area with a key that changes at every boot, or
// switches it off where that is not possible (D98). The init system opens
// it, now and at every boot (D327); the record is for an upgrade and the
// undo.
func (c *Conversion) swap(ctx context.Context) ([]string, error) {
	areas, err := c.lx.SwapAreas(ctx)
	if err != nil {
		return nil, fmt.Errorf("swap: %w", err)
	}
	var notes []string
	for _, a := range areas {
		if a.Device == "" {
			if err := c.lx.DisableSwap(ctx, a); err != nil {
				return notes, fmt.Errorf("swap: %w", err)
			}
			notes = append(notes, fmt.Sprintf("swap area %s was disabled. It cannot be encrypted because %s", a.Source, a.Reason))
			continue
		}
		rec, err := c.lx.TakeOverSwap(ctx, a)
		if err != nil {
			return notes, fmt.Errorf("swap: %w", err)
		}
		c.state.Swap = append(c.state.Swap, rec)
		if err := localstate.Save(c.lx.StateDir, c.state); err != nil {
			return notes, err
		}
		notes = append(notes, fmt.Sprintf("swap area %s is now encrypted with a new key at each start. Hibernation is not available now", a.Source))
	}
	if len(notes) == 0 {
		notes = append(notes, "there is no swap area to encrypt")
	}
	return notes, nil
}

func (c *Conversion) harden(ctx context.Context) ([]string, error) {
	if err := c.lx.HardenMemory(ctx); err != nil {
		return nil, fmt.Errorf("hardening: %w", err)
	}
	return []string{"no core dumps. A process cannot debug another process"}, nil
}

// atBoot: from now on the machine starts vgwd at every boot, and vgwd
// places the interfaces before anything else runs (D14).
func (c *Conversion) atBoot(ctx context.Context) ([]string, error) {
	dir := c.Program
	if dir == "" {
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		dir = filepath.Dir(self)
	}
	vgwd := filepath.Join(dir, "vgwd")
	if _, err := os.Stat(vgwd); err != nil {
		return nil, fmt.Errorf("vgwd is not in the directory of this program: %w", err)
	}
	changed, err := c.lx.StartAtBoot(ctx, vgwd)
	if err != nil {
		return nil, fmt.Errorf("start at boot: %w", err)
	}
	if changed {
		return []string{"vgwd will start at every boot"}, nil
	}
	return []string{"vgwd starts at every boot already"}, nil
}

// arm: a first conversion stays only if the admin confirms that the
// gateway is still reachable (SPEC §3 step 7). vgwd keeps the time.
func (c *Conversion) arm(context.Context) ([]string, error) {
	if !c.First {
		return []string{"not necessary, because this machine was converted and confirmed before"}, nil
	}
	c.Deadline = time.Now().Add(c.Timeout)
	if err := confirm.Arm(c.lx.StateDir, c.Deadline); err != nil {
		return nil, fmt.Errorf("start the confirm timer: %w", err)
	}
	return []string{fmt.Sprintf("you must confirm within %s, before %s", Plain(c.Timeout), c.Deadline.Format("15:04:05"))}, nil
}

// ssh: a public key and nothing else, for every user of the machine
// (D362). The undo of the conversion takes it back.
func (c *Conversion) ssh(ctx context.Context) ([]string, error) {
	notes, err := c.lx.KeysOnlySSH(ctx)
	if err != nil {
		return nil, fmt.Errorf("SSH: %w", err)
	}
	return append([]string{"from now on, SSH accepts a public key and no password. The console does not change"}, notes...), nil
}

func (c *Conversion) start(ctx context.Context) ([]string, error) {
	if err := c.lx.StartNow(ctx); err != nil {
		return nil, fmt.Errorf("start vgwd: %w", err)
	}
	return []string{"vgwd is running"}, nil
}

// Plain writes a duration the way a person would: "10 minutes".
func Plain(d time.Duration) string {
	if d%time.Minute == 0 {
		if n := int(d / time.Minute); n == 1 {
			return "1 minute"
		} else {
			return fmt.Sprintf("%d minutes", n)
		}
	}
	return fmt.Sprintf("%d seconds", int(d/time.Second))
}
