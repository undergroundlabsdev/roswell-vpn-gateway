// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// The two services the product enables (D14, D315): vgwd's, and the
// watch's, which runs the minor daemons and watches the critical ones.
// vgwd starts every other service itself.
const (
	unitName      = "roswell-vgwd.service"
	watchUnitName = "roswell-watchdog.service"
	unitDir       = "etc/systemd/system"
)

// watchUnitText is the watchdog's service (D315). It runs as root: it reads
// every process's mapped files, starts services and runs the SNMP and LLDP
// daemons, which drop to their own users. What it may do is bounded by
// its AppArmor profile and the capabilities below, which are its own and
// those its two daemons need.
func watchUnitText(program string) []byte {
	return []byte(`# Roswell VPN Gateway. Written by vgw-init; do not edit.
[Unit]
Description=Roswell VPN Gateway watchdog (vgw-watchdog)
# After vgwd, which makes /run/roswell and says what it wants watched: one
# started before it found vgwd not running yet (found on an install from
# the ISO). vgwd says when it answers (D332), so the watchdog starts then.
After=local-fs.target roswell-vgwd.service
ConditionPathExists=` + program + `

[Service]
Type=notify
ExecStart=` + program + `
Restart=always
RestartSec=5
# It tells systemd it is alive at every check; one that hangs is restarted.
# A restart of a service it waits for may take minutes.
WatchdogSec=300
# Its directory, made by systemd before it starts: /run/roswell may not be
# there yet, as vgwd makes it once running. Kept when the watchdog restarts,
# since vgwd writes what it wants only when that changes.
RuntimeDirectory=roswell/watch
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
LimitCORE=0
CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_KILL CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_NET_RAW CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_SYS_CHROOT CAP_AUDIT_WRITE
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
ProtectClock=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET

[Install]
WantedBy=multi-user.target
`)
}

// rootCapNames are RootKeeps by systemd's names.
const rootCapNames = "CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_KILL CAP_SETGID " +
	"CAP_SETUID CAP_SETPCAP CAP_NET_BIND_SERVICE CAP_NET_ADMIN CAP_NET_RAW CAP_IPC_LOCK CAP_SYS_ADMIN " +
	"CAP_SYS_RESOURCE CAP_MKNOD CAP_AUDIT_WRITE CAP_BPF CAP_SYS_PTRACE"

func unitText(program string) []byte {
	return []byte(`# Roswell VPN Gateway. Written by vgw-init; do not edit.
[Unit]
Description=Roswell VPN Gateway supervisor (vgwd)
# The management interface belongs to the operating system and comes up
# with or without the product (D8).
After=local-fs.target networking.service
ConditionPathExists=` + program + `

[Service]
# vgwd says when its control socket answers (D332): until then it is
# starting, which the watchdog, started after it, leaves alone. A start that
# has not ended in 5 minutes hangs: systemd stops it and starts it again.
Type=notify
NotifyAccess=main
TimeoutStartSec=300
ExecStart=` + program + `
Restart=on-failure
RestartSec=5
LimitCORE=0
# On top of what vgwd does to itself (D297). vgwd changes the network, the
# daemons' files and their services, and writes a bundle wherever root on
# the console names: the file system stays as it is.
CapabilityBoundingSet=` + rootCapNames + `
ProtectClock=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET AF_ALG

[Install]
WantedBy=multi-user.target
`)
}

// HardenMemory implements System.
func (l *Linux) HardenMemory(context.Context) error {
	for _, kv := range [][2]string{
		{"fs/suid_dumpable", "0"},
		{"kernel/core_pattern", "|/bin/false"},
		{"kernel/yama/ptrace_scope", "2"},
	} {
		if err := l.setParam(kv[0], kv[1]); err != nil {
			return err
		}
	}
	return nil
}

// ProtectProcess implements System.
func (l *Linux) ProtectProcess() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("core size limit: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("mark not dumpable: %w", err)
	}
	return nil
}

// StartAtBoot implements System.
func (l *Linux) StartAtBoot(ctx context.Context, program string) (bool, error) {
	if !filepath.IsAbs(program) {
		return false, fmt.Errorf("program path %q is not absolute", program)
	}
	changed := false
	// The watchdog's first: vgwd's enabled is what counts the machine as
	// converted (D306).
	for _, u := range []struct {
		name string
		text []byte
	}{
		{watchUnitName, watchUnitText(filepath.Join(filepath.Dir(program), "vgw-watchdog"))},
		{unitName, unitText(program)},
	} {
		path := filepath.Join(l.SysRoot, unitDir, u.name)
		if cur, err := os.ReadFile(path); err != nil || !bytes.Equal(cur, u.text) {
			if err := os.WriteFile(path, u.text, 0o644); err != nil {
				return false, err
			}
			changed = true
			if out, err := exec.CommandContext(ctx, "systemctl", "daemon-reload").CombinedOutput(); err != nil {
				return true, fmt.Errorf("systemctl daemon-reload: %v: %s", err, bytes.TrimSpace(out))
			}
		}
		if err := exec.CommandContext(ctx, "systemctl", "is-enabled", "--quiet", u.name).Run(); err != nil {
			if out, err := exec.CommandContext(ctx, "systemctl", "enable", u.name).CombinedOutput(); err != nil {
				return changed, fmt.Errorf("systemctl enable %s: %v: %s", u.name, err, bytes.TrimSpace(out))
			}
			changed = true
		}
	}
	return changed, nil
}

// EnabledAtBoot reports whether vgwd's service is enabled: the last step
// of a conversion that was carried out to its end. A service file without
// it is one an undo left (D306).
func (l *Linux) EnabledAtBoot() bool {
	_, err := os.Stat(filepath.Join(l.SysRoot, BootLink))
	return err == nil
}

// BootLink is the link that enables vgwd's service; the setup wizard's
// service runs only while it is missing.
const BootLink = "etc/systemd/system/multi-user.target.wants/" + unitName

// StartNow implements System: the watchdog, then vgwd.
func (l *Linux) StartNow(ctx context.Context) error {
	// vgwd first: the watchdog looks at it as soon as it starts.
	for _, u := range []string{unitName, watchUnitName} {
		if out, err := exec.CommandContext(ctx, "systemctl", "start", u).CombinedOutput(); err != nil {
			return fmt.Errorf("systemctl start %s: %v: %s", u, err, bytes.TrimSpace(out))
		}
	}
	return nil
}

// NoStartAtBoot implements System.
func (l *Linux) NoStartAtBoot(ctx context.Context) error {
	path := filepath.Join(l.SysRoot, unitDir, unitName)
	if _, err := os.Stat(path); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	// "disable" without "--now": the caller may be the program itself.
	if out, err := exec.CommandContext(ctx, "systemctl", "disable", unitName).CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl disable: %v: %s", err, bytes.TrimSpace(out))
	}
	// The watchdog then stops watching vgwd; it is not started at the next boot.
	_ = exec.CommandContext(ctx, "systemctl", "disable", watchUnitName).Run()
	// vgwd, which calls this when a conversion is not confirmed, may not
	// change its own service file under its AppArmor profile (D297): that
	// would let it loosen its own confinement for the next start. A
	// disabled service does not start, so the file is then left as it is;
	// the next conversion writes it again (D306).
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrPermission) {
		return err
	}
	_ = exec.CommandContext(ctx, "systemctl", "daemon-reload").Run()
	return nil
}

// Reboot implements System.
func (l *Linux) Reboot(ctx context.Context) error {
	if err := exec.CommandContext(ctx, "systemctl", "reboot").Run(); err == nil {
		return nil
	}
	// No init system to ask: flush the disks and ask the kernel.
	unix.Sync()
	return unix.Reboot(unix.LINUX_REBOOT_CMD_RESTART)
}
