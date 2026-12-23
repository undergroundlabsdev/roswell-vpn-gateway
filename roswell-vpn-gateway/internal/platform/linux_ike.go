// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"roswell-vpn-gateway/internal/pki"
	"roswell-vpn-gateway/internal/safefile"
	"roswell-vpn-gateway/internal/watch"
)

// One IKE daemon per outside routing instance (D47). Each has its own
// settings, swanctl directory, control socket and unprivileged user (D80),
// all named after the instance. The daemon and swanctl are the operating
// system's strongSwan, and the operating system's service manager runs
// each daemon as a service of its own (D267): a restart of vgwd leaves
// them, and their tunnels, alone.
const (
	ikeConfRoot = "etc/roswell/ike"
	ikeRunRoot  = "run/roswell/ike"
	ikeDaemon   = "/usr/sbin/charon-systemd"
	ikeSwanctl  = "/usr/sbin/swanctl"
	ikeUserFmt  = "vgw-ike-out-%02d"
	ikeUnitPre  = "roswell-ike-"
	ikeUnitSuf  = ".service"
	// The plugins the daemon loads: the ones the product's own build had
	// (D78), all cryptography through OpenSSL.
	ikePlugins     = "openssl nonce pem x509 revocation constraints pubkey pkcs1 pkcs8 kernel-netlink socket-default vici"
	ikeToolPlugins = "openssl pem x509 revocation constraints pubkey pkcs1 pkcs8"
)

func ikeUnit(label string) string { return ikeUnitPre + label + ikeUnitSuf }

func (l *Linux) ikeDir(out Instance) string { return l.path(filepath.Join(ikeConfRoot, out.Label())) }
func (l *Linux) ikeRun(out Instance) string { return l.path(filepath.Join(ikeRunRoot, out.Label())) }
func ikeUser(out Instance) string           { return fmt.Sprintf(ikeUserFmt, out.Number) }
func (l *Linux) ikeURI(out Instance) string {
	return "unix://" + filepath.Join(l.ikeRun(out), "charon.vici")
}

// writeIfChanged writes a file that root owns, never through a link put
// in its place (D293).
func writeIfChanged(path string, data []byte, mode os.FileMode) error {
	_, err := safefile.WriteIfChanged(path, data, mode, safefile.Keep, safefile.Keep)
	return err
}

// WriteIKE implements IKE.
func (l *Linux) WriteIKE(ctx context.Context, out Instance, ports []string, swanctl string, creds map[string][]byte) (bool, error) {
	if out.Kind != Outside {
		return false, fmt.Errorf("an IKE daemon runs only in an outside instance")
	}
	user := ikeUser(out)
	if _, err := l.run(ctx, "id", "-u", user); err != nil {
		if _, err := l.run(ctx, "useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
			"--shell", "/usr/sbin/nologin", "--user-group", user); err != nil {
			return false, fmt.Errorf("create user %s: %w", user, err)
		}
	}
	dir := l.ikeDir(out)
	for _, d := range []string{dir, filepath.Join(dir, "swanctl"), l.ikeRun(out)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return false, err
		}
	}
	// What keeps the daemon inside its instance (D77): only its own
	// interfaces, no routes of its own, no route lookups in other tables.
	// MOBIKE is switched off per connection by the renderer.
	conf := ikeSettingsText(ports, user, filepath.Join(l.ikeRun(out), "charon.vici"))
	large := largeMessages(creds)
	if large {
		conf = strings.Replace(conf, "  plugins {\n", ikeMaxPacket+"  plugins {\n", 1)
	}
	settings := filepath.Join(dir, "strongswan.conf")
	old, readErr := os.ReadFile(settings)
	// The larger limit restarts the daemon when it comes; when it goes,
	// it is left to the daemon's next start (D345).
	// A daemon that runs with another limit (30000 before D346) takes
	// the new one by a restart too; one without the line has none to
	// change.
	restart := readErr == nil && (ikeRestartKey(string(old)) != ikeRestartKey(conf) ||
		large && !strings.Contains(string(old), ikeMaxPacket))
	if err := writeIfChanged(settings, []byte(conf), 0o600); err != nil {
		return false, err
	}
	if err := writeIfChanged(filepath.Join(dir, "swanctl", "swanctl.conf"), []byte(swanctl), 0o600); err != nil {
		return false, err
	}
	// Credentials: exactly the ones handed over. swanctl, run as root,
	// reads them and passes them to the daemon; the daemon's own user
	// cannot read the directory.
	for _, kind := range []string{CredCert, CredKey, CredCA, CredCRL} {
		d := filepath.Join(dir, "swanctl", kind)
		if err := os.MkdirAll(d, 0o700); err != nil {
			return false, err
		}
		entries, err := os.ReadDir(d)
		if err != nil {
			return false, err
		}
		for _, e := range entries {
			if _, keep := creds[kind+"/"+e.Name()]; !keep {
				if err := os.Remove(filepath.Join(d, e.Name())); err != nil {
					return false, err
				}
			}
		}
	}
	for name, data := range creds {
		kind, file, ok := strings.Cut(name, "/")
		if !ok || file != filepath.Base(file) || (kind != CredCert && kind != CredKey && kind != CredCA && kind != CredCRL) {
			return false, fmt.Errorf("credential name %q is not valid", name)
		}
		if err := writeIfChanged(filepath.Join(dir, "swanctl", kind, file), data, 0o600); err != nil {
			return false, err
		}
	}
	return restart, nil
}

// ikeSettingsText is one IKE daemon's settings file. A change to it restarts
// the daemon on the gateways that are upgraded, and with it every tunnel of
// that Outside interface (testdata/ike-daemon holds the text of the release
// in use), unless only its logging changed (ikeRestartKey).
func ikeSettingsText(ports []string, user, socket string) string {
	return fmt.Sprintf(`# Written by the Roswell VPN Gateway. Do not edit.
charon-systemd {
  load = %s
  install_routes = no
  routing_table = 0
  interfaces_use = %s
  user = %s
  group = %s
  plugins {
    vici {
      socket = unix://%s
    }
  }
%s}
# swanctl reads this file too: only the plugins that read keys and
# certificates.
swanctl {
  load = %s
}
`, ikePlugins, strings.Join(ports, ","), user, user, socket, ikeLogSettings, ikeToolPlugins)
}

// ikeMaxPacket raises the size of an IKE message the daemon accepts, once
// put together from its fragments, from strongSwan's 10000 bytes to 65535,
// the most a UDP datagram can carry (D345, D346; 30000 before D346). An
// IKE_AUTH message with an ML-DSA-87 certificate is about 12.5 KB (the
// certificate 7.4 KB, the signature 4.6 KB), 20 KB with an intermediate
// CA's certificate too; Cisco measured an ML-DSA-65 IKE_AUTH at 20,752
// bytes, and longer chains pass 30000. A larger one is dropped
// ("fragmented IKE message is too large"). It is written only for a daemon
// that is given an ML-DSA certificate, so that an upgrade restarts no
// daemon for it.
const ikeMaxPacket = "  max_packet = 65535\n"

// ikeMaxPacketLine is the line with any value, as an earlier release may
// have written it.
var ikeMaxPacketLine = regexp.MustCompile(`(?m)^  max_packet = [0-9]+\n`)

// largeMessages reports whether credentials hold an ML-DSA certificate:
// this gateway's, a peer's or a CA's (D345).
func largeMessages(creds map[string][]byte) bool {
	for name, data := range creds {
		kind, _, _ := strings.Cut(name, "/")
		if kind != CredCert && kind != CredCA {
			continue
		}
		certs, err := pki.ParseCerts(data)
		if err != nil {
			continue
		}
		for _, c := range certs {
			if pki.IsMLDSA(c) {
				return true
			}
		}
	}
	return false
}

// ikeLogSettings is the daemon's logging. Each line of the log names its
// VPN Connection (D264), which the journal's own logger cannot, so the lines
// go through syslog, and through one syslog logger only: the journal keeps
// every syslog line whatever its facility, and a second logger (auth at
// level 0, as in strongSwan's defaults) wrote each line of level 0 twice
// (D339).
const ikeLogSettings = `  # Each line of the log names its VPN Connection (D264); the journal's own
  # logger cannot, so the lines go through syslog, once (D339).
  journal {
    default = -1
  }
  syslog {
    daemon {
      ike_name = yes
    }
  }
`

// ikeLogSettingsBefore are the logging parts of earlier releases' settings.
var ikeLogSettingsBefore = []string{
	// From D264 to D339: a second logger, auth at level 0.
	`  # Each line of the log names its VPN Connection (D264); the journal's own
  # logger cannot, so the lines go through syslog.
  journal {
    default = -1
  }
  syslog {
    daemon {
      ike_name = yes
    }
    auth {
      default = 0
      ike_name = yes
    }
  }
`,
}

// ikeRestartKey is the part of a settings file whose change restarts the
// daemon: all of it but the logging. A change of the logging alone takes
// effect at the daemon's next start (a reboot, the watchdog's restart after a
// strongSwan upgrade, a changed port), so that an upgrade that changes only
// the log does not renegotiate every tunnel (D273, D339). The daemon cannot
// be told to read the file again instead: it runs as its own user, which
// cannot read it.
func ikeRestartKey(text string) string {
	text = ikeMaxPacketLine.ReplaceAllString(text, "")
	for _, b := range append([]string{ikeLogSettings}, ikeLogSettingsBefore...) {
		if strings.Contains(text, b) {
			return strings.Replace(text, b, "", 1)
		}
	}
	return text
}

func ikeUnitText(label, vrfName, settings, runDir string) string {
	return `# Roswell VPN Gateway. Written by vgwd; do not edit.
[Unit]
Description=Roswell VPN Gateway IKE daemon of ` + label + `

[Service]
Type=notify
Environment=STRONGSWAN_CONF=` + settings + `
# Into the routing instance, then the daemon. The instance is a control
# group below the service's own.
ExecStart=/usr/sbin/ip vrf exec ` + vrfName + ` ` + ikeDaemon + `
Delegate=yes
Restart=on-failure
RestartSec=5
LimitCORE=0
# The daemon faces the Internet (D297). It reads its settings and opens
# its control socket; ip puts it in its routing instance (a control group
# with a BPF program: SYS_ADMIN and BPF), then it becomes its own user
# with NET_ADMIN only (dropping the others needs SETPCAP). AppArmor's
# roswell-ike, where AppArmor runs.
AppArmorProfile=-roswell-ike
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_CHOWN CAP_DAC_OVERRIDE CAP_SYS_ADMIN CAP_BPF
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=` + runDir + `
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
`
}

// StartIKE implements IKE. The service is not enabled: the instance it
// runs in exists only once vgwd has made it, so vgwd starts it.
func (l *Linux) StartIKE(ctx context.Context, out Instance, restart bool) (started, restarted bool, err error) {
	vrfName, _ := deviceOf(out)
	unit := ikeUnit(out.Label())
	file := filepath.Join(l.path(unitDir), unit)
	text := ikeUnitText(out.Label(), vrfName, filepath.Join(l.ikeDir(out), "strongswan.conf"), l.ikeRun(out))
	if old, readErr := os.ReadFile(file); readErr != nil || string(old) != text {
		if err := writeIfChanged(file, []byte(text), 0o644); err != nil {
			return false, false, err
		}
		if _, err := l.run(ctx, "systemctl", "daemon-reload"); err != nil {
			return false, false, fmt.Errorf("service manager: %w", err)
		}
		// A changed service takes effect when the daemon starts.
		restart = restart || readErr == nil
	}
	// Watched by the watchdog (D315), which asks it for its statistics.
	if err := l.wantService(watch.Service{Unit: unit, Probe: watch.ProbeIKE, Arg: "/" + filepath.Join(ikeRunRoot, out.Label(), "charon.vici")}, true); err != nil {
		return false, false, err
	}
	_, inactive := l.run(ctx, "systemctl", "is-active", "--quiet", unit)
	switch {
	case inactive != nil:
		if out, err := l.run(ctx, "systemctl", "start", unit); err != nil {
			return false, false, fmt.Errorf("start %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
		}
		return true, false, nil
	case restart:
		if out, err := l.run(ctx, "systemctl", "restart", unit); err != nil {
			return false, false, fmt.Errorf("restart %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
		}
		return false, true, nil
	}
	return false, false, nil
}

// StopIKE implements IKE.
func (l *Linux) StopIKE(ctx context.Context, label string) error {
	unit := ikeUnit(label)
	file := filepath.Join(l.path(unitDir), unit)
	if err := l.wantService(watch.Service{Unit: unit}, false); err != nil {
		return err
	}
	if _, err := os.Stat(file); err == nil {
		if out, err := l.run(ctx, "systemctl", "stop", unit); err != nil {
			return fmt.Errorf("stop %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
		}
		if err := os.Remove(file); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	// The daemon's files go with it (D274): they hold the pre-shared keys
	// and private keys of VPN Connections that are no longer there.
	if reIKELabel.MatchString(label) {
		for _, root := range []string{ikeConfRoot, ikeRunRoot} {
			if err := os.RemoveAll(l.path(filepath.Join(root, label))); err != nil {
				return err
			}
		}
	}
	_, err := l.run(ctx, "systemctl", "daemon-reload")
	return err
}

// reIKELabel is the label of an outside routing instance, as a directory
// name that is safe to remove.
var reIKELabel = regexp.MustCompile(`^VR-OUT-[0-9]{4}$`)

// IKEServices implements IKE.
func (l *Linux) IKEServices(context.Context) ([]string, error) {
	entries, err := os.ReadDir(l.path(unitDir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var labels []string
	seen := map[string]bool{}
	for _, e := range entries {
		if n := e.Name(); strings.HasPrefix(n, ikeUnitPre) && strings.HasSuffix(n, ikeUnitSuf) {
			l := strings.TrimSuffix(strings.TrimPrefix(n, ikeUnitPre), ikeUnitSuf)
			labels, seen[l] = append(labels, l), true
		}
	}
	// A daemon's files without a service: left by a release that did not
	// remove them (D274). They count, so that they are removed too.
	dirs, _ := os.ReadDir(l.path(ikeConfRoot))
	for _, e := range dirs {
		if n := e.Name(); e.IsDir() && reIKELabel.MatchString(n) && !seen[n] {
			labels = append(labels, n)
		}
	}
	return labels, nil
}

func (l *Linux) swanctl(ctx context.Context, out Instance, args ...string) (string, error) {
	// swanctl takes its directory from the environment.
	full := append([]string{"SWANCTL_DIR=" + filepath.Join(l.ikeDir(out), "swanctl"),
		"STRONGSWAN_CONF=" + filepath.Join(l.ikeDir(out), "strongswan.conf"), ikeSwanctl}, args...)
	full = append(full, "--uri", l.ikeURI(out))
	b, err := l.run(ctx, "env", full...)
	return string(b), err
}

// LoadIKE implements IKE. The daemon may have just been started, so its
// control socket is waited for.
func (l *Linux) LoadIKE(ctx context.Context, out Instance) (string, error) {
	var err error
	for i := 0; i < 40; i++ {
		if _, err = l.swanctl(ctx, out, "--stats"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	if err != nil {
		return "", fmt.Errorf("the IKE daemon of %s does not answer: %w", out.Label(), err)
	}
	return l.swanctl(ctx, out, "--load-all", "--noprompt")
}

// IKEStatus implements IKE.
func (l *Linux) IKEStatus(ctx context.Context, out Instance) (string, error) {
	return l.swanctl(ctx, out, "--list-sas")
}

// IKESAs implements IKE.
func (l *Linux) IKESAs(ctx context.Context, out Instance) ([]IKESA, error) {
	text, err := l.swanctl(ctx, out, "--list-sas")
	if err != nil {
		return nil, err
	}
	return ParseIKESAs(text), nil
}

// CloseIKESA implements IKE. With --force and --timeout the daemon sends
// the delete, waits that long for the answer and then removes the SA
// itself; without --timeout it removes it at once (D331).
func (l *Linux) CloseIKESA(ctx context.Context, out Instance, id uint32, wait time.Duration) (bool, error) {
	args := []string{"--terminate", "--ike-id", strconv.FormatUint(uint64(id), 10), "--force"}
	secs := 0
	if wait > 0 {
		secs = int((wait + time.Second - 1) / time.Second)
		args = append(args, "--timeout", strconv.Itoa(secs))
	}
	// A daemon that does not answer swanctl does not hold the commit.
	ctx, cancel := context.WithTimeout(ctx, time.Duration(secs)*time.Second+10*time.Second)
	defer cancel()
	text, err := l.swanctl(ctx, out, args...)
	if err == nil {
		return secs == 0, nil
	}
	said := text + " " + err.Error()
	switch {
	case strings.Contains(said, "no matching SAs"):
		// Gone already, closed by the peer or the daemon.
		return false, nil
	case strings.Contains(said, "terminating SA failed"):
		// No answer in time: the daemon removed it without one.
		return true, nil
	}
	return true, err
}

// InitiateIKE implements IKE. swanctl waits up to its timeout and then
// leaves the daemon to go on; a peer that refuses or does not answer is
// not an error here: the next look sees whether the tunnel came up.
func (l *Linux) InitiateIKE(ctx context.Context, out Instance, name string) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	text, err := l.swanctl(ctx, out, "--initiate", "--ike", name, "--child", name, "--timeout", "2")
	if err != nil && strings.Contains(text+err.Error(), "no config named") {
		return fmt.Errorf("the IKE daemon of %s has no VPN Connection %s", out.Label(), name)
	}
	return nil
}

// IKEAlgorithms implements IKE. Every daemon is the same program, so the
// first that answers is asked.
func (l *Linux) IKEAlgorithms(ctx context.Context) (map[string]bool, error) {
	entries, err := os.ReadDir(l.path(ikeRunRoot))
	if err != nil {
		return nil, nil
	}
	for _, e := range entries {
		dir := l.path(filepath.Join(ikeConfRoot, e.Name()))
		b, err := l.run(ctx, "env", "SWANCTL_DIR="+filepath.Join(dir, "swanctl"),
			"STRONGSWAN_CONF="+filepath.Join(dir, "strongswan.conf"), ikeSwanctl, "--list-algs",
			"--uri", "unix://"+filepath.Join(l.path(ikeRunRoot), e.Name(), "charon.vici"))
		if err != nil {
			continue
		}
		if have := parseAlgorithms(string(b)); len(have) > 0 {
			return have, nil
		}
	}
	return nil, nil
}

// IKEInvocations reads, for each IKE daemon's service, systemd's ID of its
// present run: it changes whenever the service starts again, whoever
// started it (D315). A service that does not run has none.
func (l *Linux) IKEInvocations(ctx context.Context) (map[string]string, error) {
	labels, err := l.IKEServices(ctx)
	if err != nil || len(labels) == 0 {
		return nil, err
	}
	args := []string{"show", "-p", "Id", "-p", "InvocationID"}
	for _, label := range labels {
		args = append(args, ikeUnit(label))
	}
	out, err := l.run(ctx, "systemctl", args...)
	if err != nil {
		return nil, err
	}
	ids := map[string]string{}
	id := ""
	for _, ln := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(ln, "Id="):
			id = strings.TrimPrefix(ln, "Id=")
			ids[id] = ""
		case strings.HasPrefix(ln, "InvocationID=") && id != "":
			ids[id] = strings.TrimPrefix(ln, "InvocationID=")
		}
	}
	return ids, nil
}
