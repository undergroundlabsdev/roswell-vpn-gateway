// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// What the setup wizard does to the operating system before the conversion
// (D305): the management port, the name, the time. Everything here is the
// operating system's own configuration, which keeps working without the
// product (D8).

// ProbeCarrier reports which of the ports has a cable connected. A port
// that is switched off is switched on to look and off again: the only
// way to see the cable, and done for the wizard alone (D305; INSTALL §2.2
// reads the ports as they are).
func (l *Linux) ProbeCarrier(ctx context.Context, ports []Port) map[string]bool {
	out := map[string]bool{}
	var raised []string
	for _, p := range ports {
		if p.AdminUp {
			continue
		}
		if _, err := l.run(ctx, "ip", "link", "set", "dev", p.Name, "up"); err == nil {
			raised = append(raised, p.Name)
		}
	}
	// A card needs a moment to see its link after it is switched on.
	if len(raised) > 0 {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			all := true
			for _, n := range raised {
				all = all && l.carrier(n)
			}
			if all {
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(250 * time.Millisecond):
			}
		}
	}
	for _, p := range ports {
		out[p.Name] = l.carrier(p.Name)
	}
	for _, n := range raised {
		_, _ = l.run(ctx, "ip", "link", "set", "dev", n, "down")
	}
	return out
}

func (l *Linux) carrier(port string) bool {
	b, err := os.ReadFile(l.path(filepath.Join("sys", "class", "net", port, "carrier")))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// Blink makes the port's light flash for a while, where its driver can,
// so that the admin finds it on the machine.
func (l *Linux) Blink(ctx context.Context, port string, d time.Duration) error {
	secs := int(d / time.Second)
	if secs < 1 {
		secs = 1
	}
	c, cancel := context.WithTimeout(ctx, d+5*time.Second)
	defer cancel()
	if _, err := l.run(c, "ethtool", "--identify", port, strconv.Itoa(secs)); err != nil {
		return errors.New("the light of this port cannot blink (its driver does not support this function)")
	}
	return nil
}

// SetUpManagementPort writes the management port into the operating
// system's network configuration and brings it up with it. The file of
// before is kept once, as interfaces.pre-roswell.
func (l *Linux) SetUpManagementPort(ctx context.Context, port string, m MgmtSetup) ([]string, error) {
	var notes []string
	path := l.path(filepath.Join("etc", "network", "interfaces"))
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if len(old) == 0 {
		old = []byte("source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n")
	}
	text := SetupInterfaces(string(old), port, m)
	if text != string(old) {
		if _, err := os.Stat(path + ".pre-roswell"); err != nil {
			_ = os.WriteFile(path+".pre-roswell", old, 0o644)
		}
		if err := writeFileAtomic(path, []byte(text), 0o644); err != nil {
			return nil, err
		}
		notes = append(notes, path+" written")
	}
	_ = l.setParam(filepath.Join("net", "ipv6", "conf", port, "disable_ipv6"), map[bool]string{true: "1", false: "0"}[m.V6 == "off" || m.V6 == ""])
	// Down with the old settings (there may be none), and up with the new.
	_, _ = l.run(ctx, "ifdown", "--force", port)
	_, _ = l.run(ctx, "ip", "addr", "flush", "dev", port, "scope", "global")
	c, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	if _, err := l.run(c, "ifup", port); err != nil {
		return notes, fmt.Errorf("bring %s up: %w", port, err)
	}
	if m.DHCP {
		// The address may come a moment after ifup returns.
		deadline := time.Now().Add(30 * time.Second)
		for {
			if a := l.v4Of(ctx, port); a.IsValid() {
				notes = append(notes, fmt.Sprintf("%s has the address %s from DHCP", port, a))
				break
			}
			if time.Now().After(deadline) {
				return notes, fmt.Errorf("%s did not get an address from DHCP in 30 seconds", port)
			}
			time.Sleep(time.Second)
		}
	} else {
		notes = append(notes, fmt.Sprintf("%s has the address %s", port, m.Addr))
	}
	return notes, nil
}

// v4Of is the port's first IPv4 address, from DHCP or not.
func (l *Linux) v4Of(ctx context.Context, port string) netip.Prefix {
	ports, err := l.Ports(ctx)
	if err != nil {
		return netip.Prefix{}
	}
	for _, p := range ports {
		if p.Name != port {
			continue
		}
		for _, a := range p.Addrs {
			if a.Addr().Is4() {
				return a
			}
		}
	}
	return netip.Prefix{}
}

// ManagementAddrs are the port's addresses now, IPv4 first, without
// link-local ones: what the admin types into a browser.
func (l *Linux) ManagementAddrs(ctx context.Context, port string) []netip.Prefix {
	ports, err := l.Ports(ctx)
	if err != nil {
		return nil
	}
	var v4, v6 []netip.Prefix
	for _, p := range ports {
		if p.Name != port {
			continue
		}
		for _, a := range p.Addrs {
			switch {
			case a.Addr().IsLinkLocalUnicast():
			case a.Addr().Is4():
				v4 = append(v4, a)
			default:
				v6 = append(v6, a)
			}
		}
	}
	return append(v4, v6...)
}

// Answers reports whether a host answers a ping within two seconds.
func (l *Linux) Answers(ctx context.Context, host netip.Addr) bool {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := l.run(c, "ping", "-n", "-c", "1", "-W", "2", host.String())
	return err == nil
}

// TimeZones lists the time zones the system knows, UTC first.
func (l *Linux) TimeZones(ctx context.Context) []string {
	var zones []string
	if out, err := l.run(ctx, "timedatectl", "list-timezones", "--no-pager"); err == nil {
		zones = strings.Fields(string(out))
	}
	if len(zones) == 0 {
		root := l.path(filepath.Join("usr", "share", "zoneinfo"))
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(root, p)
			if strings.Contains(rel, "/") && !strings.HasPrefix(rel, "posix/") && !strings.HasPrefix(rel, "right/") && !strings.HasPrefix(rel, "Etc/") {
				zones = append(zones, rel)
			}
			return nil
		})
		sort.Strings(zones)
	}
	out := []string{"UTC"}
	for _, z := range zones {
		if z != "UTC" {
			out = append(out, z)
		}
	}
	return out
}

// TimeZone is the system's time zone now.
func (l *Linux) TimeZone() string {
	if t, err := os.Readlink(l.path(filepath.Join("etc", "localtime"))); err == nil {
		if i := strings.Index(t, "zoneinfo/"); i >= 0 {
			return t[i+len("zoneinfo/"):]
		}
	}
	return "UTC"
}

// SetTimeZone sets the system's time zone.
func (l *Linux) SetTimeZone(ctx context.Context, zone string) error {
	if zone == l.TimeZone() {
		return nil
	}
	if _, err := l.run(ctx, "timedatectl", "set-timezone", zone); err != nil {
		// No timedated to ask: the link it would make.
		target := filepath.Join("/usr/share/zoneinfo", zone)
		if _, serr := os.Stat(l.path(target)); serr != nil {
			return fmt.Errorf("time zone %s: %w", zone, err)
		}
		link := l.path(filepath.Join("etc", "localtime"))
		_ = os.Remove(link)
		if err := os.Symlink(target, link); err != nil {
			return err
		}
		_ = os.WriteFile(l.path(filepath.Join("etc", "timezone")), []byte(zone+"\n"), 0o644)
	}
	return nil
}

// SetClock sets the system's clock, and the machine's own clock from it
// where there is one to set.
func (l *Linux) SetClock(ctx context.Context, t time.Time) error {
	if _, err := l.run(ctx, "date", "-u", "-s", "@"+strconv.FormatInt(t.Unix(), 10)); err != nil {
		return fmt.Errorf("set the clock: %w", err)
	}
	_, _ = l.run(ctx, "hwclock", "--systohc", "--utc")
	return nil
}

// chronySources is the setup's file of time servers for chrony; Debian's
// chrony.conf reads the directory.
const chronySources = "etc/chrony/sources.d/roswell-setup.sources"

// UseTimeServers hands the time servers to chrony and waits up to wait for
// one of them to answer; when one does, the clock is set from it at once.
// No server leaves chrony as the system had it.
func (l *Linux) UseTimeServers(ctx context.Context, servers []string, wait time.Duration) (synced bool, notes []string, err error) {
	path := l.path(chronySources)
	var b strings.Builder
	b.WriteString("# Written by the Roswell VPN Gateway setup (vgw-setup).\n")
	for _, s := range servers {
		fmt.Fprintf(&b, "server %s iburst\n", s)
	}
	if len(servers) == 0 {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, nil, err
		}
		return false, nil, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, nil, err
	}
	if err := writeFileAtomic(path, []byte(b.String()), 0o644); err != nil {
		return false, nil, err
	}
	notes = append(notes, "the time servers are given to chrony: "+strings.Join(servers, ", "))
	if _, err := l.run(ctx, "chronyc", "reload", "sources"); err != nil {
		if _, err := l.run(ctx, "systemctl", "restart", "chrony"); err != nil {
			return false, notes, fmt.Errorf("chrony: %w", err)
		}
	}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if out, err := l.run(ctx, "chronyc", "-n", "sources"); err == nil {
			for _, ln := range strings.Split(string(out), "\n") {
				// "^*" is the server the clock follows, "^+" one it may
				// follow: chrony trusts it, whichever of its sources it is.
				if strings.HasPrefix(ln, "^*") || strings.HasPrefix(ln, "^+") {
					synced = true
				}
			}
		}
		if synced {
			_, _ = l.run(ctx, "chronyc", "makestep")
			_, _ = l.run(ctx, "hwclock", "--systohc", "--utc")
			notes = append(notes, "the clock is set from a time server")
			return true, notes, nil
		}
		select {
		case <-ctx.Done():
			return false, notes, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	notes = append(notes, "no time server answered yet. The clock is not changed")
	return false, notes, nil
}

// PowerOff switches the machine off.
func (l *Linux) PowerOff(ctx context.Context) error {
	_, err := l.run(ctx, "systemctl", "poweroff")
	return err
}

// HostNames returns the host name and the full name (empty without a
// domain), as /etc/hosts gives it (D355).
func (l *Linux) HostNames() (host, fqdn string) {
	host, _ = os.Hostname()
	if h, _, ok := strings.Cut(host, "."); ok {
		fqdn, host = host, h
	}
	if b, err := os.ReadFile(l.path(filepath.Join("etc", "hosts"))); err == nil {
		if f := FQDNFromHosts(string(b), host); f != "" {
			fqdn = f
		}
	}
	return host, fqdn
}

// SetHostName sets the host name, and the line of /etc/hosts that names
// this machine.
func (l *Linux) SetHostName(ctx context.Context, host, domain string) error {
	if _, err := l.run(ctx, "hostnamectl", "set-hostname", host); err != nil {
		if err := writeFileAtomic(l.path(filepath.Join("etc", "hostname")), []byte(host+"\n"), 0o644); err != nil {
			return err
		}
		if _, err := l.run(ctx, "hostname", host); err != nil {
			return err
		}
	}
	path := l.path(filepath.Join("etc", "hosts"))
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if text := HostsFile(string(old), host, domain); text != string(old) {
		return writeFileAtomic(path, []byte(text), 0o644)
	}
	return nil
}

// SetNameServers writes resolv.conf with exactly these name servers and
// search domains: none means none. A resolv.conf that is a link belongs to
// another program and is left alone, with a note.
func (l *Linux) SetNameServers(dns []netip.Addr, search []string) ([]string, error) {
	path := l.path(filepath.Join("etc", "resolv.conf"))
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return []string{"the name servers are not set, because " + path + " is a link that a different program writes"}, nil
	}
	if err := writeFileAtomic(path, []byte(ResolvConf("", MgmtSettings{DNS: dns, Search: search})), 0o644); err != nil {
		return nil, fmt.Errorf("name servers: %w", err)
	}
	if len(dns) == 0 {
		return []string{"there are no name servers"}, nil
	}
	return []string{"the name servers are written"}, nil
}

// SetupLock is taken by the setup wizard that runs setup, so that two
// consoles never set the machine up at once (D308). When another wizard
// has it, holder names that one's console and release is nil. The lock
// goes with the process, so a wizard that dies frees it.
func (l *Linux) SetupLock(console string) (release func(), holder string, err error) {
	path := l.path(filepath.Join("run", "roswell-setup.lock"))
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, "", err
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		b, _ := os.ReadFile(path)
		f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			if h := strings.TrimSpace(string(b)); h != "" {
				return nil, h, nil
			}
			return nil, "another console", nil
		}
		return nil, "", err
	}
	_ = f.Truncate(0)
	_, _ = f.WriteAt([]byte(console+"\n"), 0)
	return func() {
		_ = f.Truncate(0)
		_ = f.Close()
	}, "", nil
}

// SetLoginAdmin makes the operating system's administrator (D311): a user
// with a home and a shell, in the sudo group, with the password the setup
// wizard was given. A user that is there already gets the password and
// the group. Root's own login is locked by LockRoot.
func (l *Linux) SetLoginAdmin(ctx context.Context, name, password string) error {
	if _, err := user.Lookup(name); err != nil {
		if _, err := l.run(ctx, "useradd", "--create-home", "--shell", "/bin/bash", "--groups", "sudo",
			"--comment", "Roswell VPN Gateway administrator", name); err != nil {
			return fmt.Errorf("create user %s: %w", name, err)
		}
	} else if _, err := l.run(ctx, "usermod", "--append", "--groups", "sudo", name); err != nil {
		return fmt.Errorf("user %s: %w", name, err)
	}
	// The password goes on standard input, never on a command line.
	cmd := exec.CommandContext(ctx, "chpasswd")
	cmd.Stdin = strings.NewReader(name + ":" + password + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("password of %s: %v: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// HasLogin reports whether the operating system has the user, so that
// somebody can log in on a console.
func (l *Linux) HasLogin(name string) bool {
	_, err := user.Lookup(name)
	return err == nil
}

// sshdRoot is the drop-in that keeps root out of SSH; Debian's
// sshd_config reads the directory before its own settings, so it wins.
const sshdRoot = "etc/ssh/sshd_config.d/roswell-root.conf"

// LockRoot keeps root from logging in at all (D311): its password is
// locked, which closes every console, and SSH refuses it even with a key.
// Root's work is done with sudo by the administrator.
func (l *Linux) LockRoot(ctx context.Context) ([]string, error) {
	if _, err := l.run(ctx, "usermod", "--lock", "root"); err != nil {
		return nil, fmt.Errorf("lock root: %w", err)
	}
	path := l.path(sshdRoot)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	if err := writeFileAtomic(path, []byte("# Roswell VPN Gateway (D311): root does not log in; the administrator uses sudo.\nPermitRootLogin no\n"), 0o644); err != nil {
		return nil, err
	}
	notes := []string{"the password of root is locked", "SSH refuses root"}
	// A running sshd reads it at once; one that is not running, at its start.
	if _, err := l.run(ctx, "systemctl", "try-reload-or-restart", "ssh"); err != nil {
		notes = append(notes, "sshd did not reload: "+err.Error())
	}
	return notes, nil
}
