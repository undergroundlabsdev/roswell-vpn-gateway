// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Domain returns the domain of this machine: what its full name in
// /etc/hosts has after the host name (D355, D376). Empty without one.
func (l *Linux) Domain() string {
	host, fqdn := l.HostNames()
	return strings.TrimPrefix(fqdn, host+".")
}

// applyDomain writes the line of /etc/hosts that names this machine with
// the domain, or with none for an empty domain, as the setup wizard does
// (HostsFile). It says what changed, or nothing when the file names the
// machine so already.
func (l *Linux) applyDomain(domain string) (string, error) {
	host, before := l.HostNames()
	if host == "" {
		return "", errors.New("the machine has no host name")
	}
	path := l.path(filepath.Join("etc", "hosts"))
	old, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	text := HostsFile(string(old), host, domain)
	if text == string(old) {
		return "", nil
	}
	if err := writeFileAtomic(path, []byte(text), 0o644); err != nil {
		return "", err
	}
	if before == "" {
		before = host
	}
	switch after := host + "." + domain; {
	case domain == "" && before != host:
		return "the gateway has no domain now (it was " + before + ")", nil
	case domain != "" && !strings.EqualFold(after, before):
		return "the full name of the gateway is set to " + after + " (it was " + before + ")", nil
	}
	// Only the form of the line changed, not the name.
	return "", nil
}
