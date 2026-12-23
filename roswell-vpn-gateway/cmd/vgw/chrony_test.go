// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/platform"
)

func packagingFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../packaging", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// chrony runs with the product's configuration (D372): the package ships
// it and a drop-in of chrony's service that starts chronyd with it.
// Debian's chrony.conf is not changed, and is in use again after a
// removal.
func TestChronyRunsWithTheProductsConfiguration(t *testing.T) {
	yaml := packagingFile(t, "roswell-vpn-gateway.yaml")
	for _, want := range []string{
		"  - src: packaging/chrony/roswell.conf\n    dst: /etc/chrony/roswell.conf\n    type: config\n",
		"  - src: packaging/chrony/chrony-roswell.conf\n    dst: /usr/lib/systemd/system/chrony.service.d/roswell.conf\n",
	} {
		if !strings.Contains(yaml, want) {
			t.Errorf("the package lacks:\n%s", want)
		}
	}
	dropIn := packagingFile(t, "chrony/chrony-roswell.conf")
	if !strings.Contains(dropIn, "[Service]\nExecStart=\nExecStart=!/usr/sbin/chronyd $DAEMON_OPTS -f /etc/chrony/roswell.conf\n") {
		t.Errorf("the drop-in:\n%s", dropIn)
	}

	conf := packagingFile(t, "chrony/roswell.conf")
	var directives []string
	for _, l := range strings.Split(conf, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			directives = append(directives, l)
		}
	}
	dir := "/" + filepath.Dir(platform.ChronySourcesFile)
	want := []string{"sourcedir " + dir, "keyfile /etc/chrony/chrony.keys", "driftfile /var/lib/chrony/chrony.drift",
		"ntsdumpdir /var/lib/chrony", "logdir /var/log/chrony", "maxupdateskew 100.0", "rtcsync", "makestep 1 3",
		"leapseclist /usr/share/zoneinfo/leap-seconds.list", "confdir /etc/chrony/conf.d"}
	if strings.Join(directives, "\n") != strings.Join(want, "\n") {
		t.Errorf("chrony's configuration:\n%s\nwant:\n%s", strings.Join(directives, "\n"), strings.Join(want, "\n"))
	}
}

// chronyPart is the part of a maintainer script between its markers.
func chronyPart(t *testing.T, script string) string {
	t.Helper()
	text := packagingFile(t, script)
	const begin, end = "# --- chrony (D372) ---\n", "# --- end of chrony ---\n"
	i, j := strings.Index(text, begin), strings.Index(text, end)
	if i < 0 || j < i {
		t.Fatalf("%s has no part for chrony", script)
	}
	return text[i:j]
}

// runPart runs a part of a maintainer script as dpkg would, with the
// machine's files under DPKG_ROOT, and systemctl a stand-in that notes
// how it was run.
func runPart(t *testing.T, part, root string, args ...string) string {
	t.Helper()
	bin := t.TempDir()
	note := filepath.Join(t.TempDir(), "systemctl")
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\necho \"$*\" >> "+note+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "part.sh")
	if err := os.WriteFile(script, []byte("set -e\n"+part), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", append([]string{script}, args...)...)
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "DPKG_ROOT=" + root}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	b, _ := os.ReadFile(note)
	return string(b)
}

// The postinst gives chrony the default, the ntp.org pool, where vgwd has
// not written the gateway's time servers yet (a first install, and the
// upgrade from a release before D372), and keeps what vgwd wrote. With
// systemd running, chrony starts again with the drop-in.
func TestPostinstGivesChronyTheDefault(t *testing.T) {
	part := chronyPart(t, "postinstall.sh")
	root := t.TempDir()
	sources := filepath.Join(root, platform.ChronySourcesFile)
	if ran := runPart(t, part, root, "configure"); ran != "" {
		t.Errorf("without systemd: %q", ran)
	}
	b, err := os.ReadFile(sources)
	if err != nil || string(b) != platform.ChronySources(platform.TimeSync{}) {
		t.Fatalf("the default sources: %q, %v\nwant %q", b, err, platform.ChronySources(platform.TimeSync{}))
	}
	mine := platform.ChronySources(platform.TimeSync{Servers: []string{"ntp.example.com"}})
	if err := os.WriteFile(sources, []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	ran := runPart(t, part, root, "configure", "1.12.2-1")
	if b, _ := os.ReadFile(sources); string(b) != mine {
		t.Errorf("the upgrade replaced vgwd's file:\n%s", b)
	}
	if ran != "daemon-reload\ntry-restart chrony.service\n" {
		t.Errorf("systemctl: %q", ran)
	}
	if ran := runPart(t, part, root, "triggered", "/usr/lib/ipsec"); ran != "" {
		t.Errorf("the trigger restarted chrony: %q", ran)
	}
}

// At a removal, chrony is Debian's again: the gateway's sources go, and
// chrony starts again without the drop-in, which dpkg has removed.
func TestPostrmGivesChronyBack(t *testing.T) {
	part := chronyPart(t, "postremove.sh")
	root := t.TempDir()
	sources := filepath.Join(root, platform.ChronySourcesFile)
	if err := os.MkdirAll(filepath.Dir(sources), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sources, []byte(platform.ChronySources(platform.TimeSync{})), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755); err != nil {
		t.Fatal(err)
	}
	if ran := runPart(t, part, root, "upgrade", "1.12.3-1"); ran != "" {
		t.Errorf("an upgrade: %q", ran)
	}
	if _, err := os.Stat(sources); err != nil {
		t.Fatal("an upgrade removed the sources")
	}
	ran := runPart(t, part, root, "remove")
	if _, err := os.Stat(filepath.Dir(sources)); !os.IsNotExist(err) {
		t.Errorf("the directory of the sources is still there: %v", err)
	}
	if ran != "daemon-reload\ntry-restart chrony.service\n" {
		t.Errorf("systemctl: %q", ran)
	}
}

// vgwd writes the sources, deletes the file of an earlier setup, and asks
// chronyc; its AppArmor profile lets it do that and no more of chrony.
func TestVgwdMayGiveChronyItsSources(t *testing.T) {
	profile := packagingFile(t, "apparmor/roswell-vgwd")
	dir := "/" + filepath.Dir(platform.ChronySourcesFile)
	for _, want := range []string{
		"  " + dir + "/ rw,\n", "  " + dir + "/** rw,\n",
		"  /" + platform.LegacySetupSources + " w,\n",
		"  /usr/bin/chronyc mrix,\n", "  /run/chrony/ r,\n", "  /run/chrony/** rw,\n",
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("the profile lacks %q", want)
		}
	}
	if strings.Contains(profile, "/etc/chrony/** rw") || strings.Contains(profile, "/etc/chrony/roswell.conf w") {
		t.Error("vgwd may write chrony's configuration")
	}
}
