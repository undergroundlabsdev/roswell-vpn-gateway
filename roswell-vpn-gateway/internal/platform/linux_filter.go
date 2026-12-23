// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

//go:build linux

package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// nftables on Linux. The product owns one table; the distribution's own
// nftables service and file are not used and not touched.
const (
	filterFile  = "etc/roswell/filter.nft"
	filterTable = "roswell"
)

// FilterNames implements Filter.
func (l *Linux) FilterNames() (hold, vpnPattern, tunnelPattern string) {
	return holdName, "VR-*", tunnelPrefix + "*"
}

// ApplyFilter implements Filter.
func (l *Linux) ApplyFilter(ctx context.Context, ruleset string) (bool, error) {
	path := l.path(filterFile)
	cur, _ := os.ReadFile(path)
	// The kernel loses the ruleset at a reboot, so "unchanged" also needs
	// the table to be there.
	_, missing := l.run(ctx, "nft", "list", "table", "inet", filterTable)
	if string(cur) == ruleset && missing == nil {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(ruleset), 0o600); err != nil {
		return false, err
	}
	defer os.Remove(tmp)
	// Checked first: a ruleset the kernel would refuse must not replace
	// the one in force, in the kernel or on disk.
	if out, err := l.run(ctx, "nft", "-c", "-f", tmp); err != nil {
		return false, fmt.Errorf("the packet filter was refused. The previous packet filter stays in use: %s", strings.TrimSpace(string(out)))
	}
	if out, err := l.run(ctx, "nft", "-f", tmp); err != nil {
		return false, fmt.Errorf("the gateway cannot load the packet filter: %s", strings.TrimSpace(string(out)))
	}
	return true, os.Rename(tmp, path)
}

// FilterListing implements Filter.
func (l *Linux) FilterListing(ctx context.Context) (string, error) {
	out, err := l.run(ctx, "nft", "list", "table", "inet", filterTable)
	if err != nil {
		return "", fmt.Errorf("the packet filter is not loaded: %s", strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
