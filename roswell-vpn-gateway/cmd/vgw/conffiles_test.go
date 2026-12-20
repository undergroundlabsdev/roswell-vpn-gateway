// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The conffiles an earlier version had and this one does not (D344) are
// taken away by dpkg-maintscript-helper, with the same line in the preinst,
// the postinst and the postrm, so that dpkg forgets them instead of
// keeping them as obsolete conffiles of the package.
var rmConffileLine = regexp.MustCompile(`(?m)^dpkg-maintscript-helper rm_conffile (/\S+) (\S+) roswell-vpn-gateway -- "\$@"$`)

type rmConffile struct{ path, prior string }

func rmConffiles(t *testing.T, script string) []rmConffile {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("../../packaging", script))
	if err != nil {
		t.Fatal(err)
	}
	var out []rmConffile
	for _, m := range rmConffileLine.FindAllStringSubmatch(string(b), -1) {
		out = append(out, rmConffile{m[1], m[2]})
	}
	return out
}

// TestRemovedConffilesSameInEveryScript: the three scripts name the same
// conffiles with the same versions, none of them is still in the package,
// and each version is before this one, so that an upgrade to it runs them.
func TestRemovedConffilesSameInEveryScript(t *testing.T) {
	pre := rmConffiles(t, "preinstall.sh")
	if len(pre) == 0 {
		t.Fatal("the preinst takes no conffile away")
	}
	for _, s := range []string{"postinstall.sh", "postremove.sh"} {
		if got := rmConffiles(t, s); !slices.Equal(got, pre) {
			t.Errorf("%s: %v, the preinst: %v", s, got, pre)
		}
	}
	yaml, err := os.ReadFile("../../packaging/roswell-vpn-gateway.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(yaml), "preinstall: packaging/preinstall.sh") {
		t.Error("the package has no preinst")
	}
	version := pkgVersion(t)
	for _, c := range pre {
		if strings.Contains(string(yaml), "dst: "+c.path+"\n") {
			t.Errorf("%s is still in the package", c.path)
		}
		if !strings.HasSuffix(c.prior, "~") {
			t.Errorf("%s: %s does not end in ~", c.path, c.prior)
		}
		if _, err := exec.LookPath("dpkg"); err == nil {
			if err := exec.Command("dpkg", "--compare-versions", c.prior, "lt", version).Run(); err != nil {
				t.Errorf("%s: %s is not before %s", c.path, c.prior, version)
			}
		}
	}
}

func pkgVersion(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../Makefile")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^PKG_VERSION \?= (\S+)$`).FindSubmatch(b)
	if m == nil {
		t.Fatal("no PKG_VERSION in the Makefile")
	}
	return string(m[1]) + "-1"
}

// TestUpgradeForgetsRemovedConffiles runs dpkg itself, on a root of its
// own and without being root, with stand-ins of the package: 1.9.1 had the
// conffiles, 1.9.2 had not and deleted the files in its postinst (which
// left dpkg to keep them as obsolete), and this version carries the real
// preinst and the helper's lines of the real postinst and postrm. After an
// upgrade from either, and after a first install, dpkg lists none of them,
// and the files are gone, or kept as .dpkg-bak where an admin changed them.
func TestUpgradeForgetsRemovedConffiles(t *testing.T) {
	for _, p := range []string{"dpkg", "dpkg-deb", "dpkg-query", "dpkg-maintscript-helper"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skipf("no %s here", p)
		}
	}
	removed := rmConffiles(t, "preinstall.sh")
	version := pkgVersion(t)
	const kept = "/etc/apparmor.d/roswell-vgwd"
	helperLines := func(script string) string {
		var b strings.Builder
		b.WriteString("#!/bin/sh\nset -e\n")
		for _, c := range rmConffiles(t, script) {
			fmt.Fprintf(&b, "dpkg-maintscript-helper rm_conffile %s %s roswell-vpn-gateway -- \"$@\"\n", c.path, c.prior)
		}
		return b.String()
	}
	pre, err := os.ReadFile("../../packaging/preinstall.sh")
	if err != nil {
		t.Fatal(err)
	}
	debs := t.TempDir()
	build := func(v string, withOld bool, scripts map[string]string) string {
		d := t.TempDir()
		files := []string{kept}
		if withOld {
			for _, c := range removed {
				files = append(files, c.path)
			}
		}
		for _, f := range files {
			if err := os.MkdirAll(filepath.Join(d, filepath.Dir(f)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, f), []byte("profile "+f+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(d, "DEBIAN"), 0o755); err != nil {
			t.Fatal(err)
		}
		control := "Package: roswell-vpn-gateway\nVersion: " + v + "\nArchitecture: all\nMaintainer: test <test@example.com>\nDescription: test\n"
		if err := os.WriteFile(filepath.Join(d, "DEBIAN/control"), []byte(control), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "DEBIAN/conffiles"), []byte(strings.Join(files, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for name, body := range scripts {
			if err := os.WriteFile(filepath.Join(d, "DEBIAN", name), []byte(body), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		deb := filepath.Join(debs, v+".deb")
		if out, err := exec.Command("dpkg-deb", "--root-owner-group", "-b", d, deb).CombinedOutput(); err != nil {
			t.Fatalf("dpkg-deb: %v\n%s", err, out)
		}
		return deb
	}
	var del strings.Builder
	del.WriteString("#!/bin/sh\nset -e\n")
	for _, c := range removed {
		fmt.Fprintf(&del, "rm -f \"$DPKG_ROOT%s\"\n", c.path)
	}
	v191 := build("1.9.1-1", true, nil)
	v192 := build("1.9.2-1", false, map[string]string{"postinst": del.String()})
	cur := build(version, false, map[string]string{
		"preinst":  string(pre),
		"postinst": helperLines("postinstall.sh"),
		"postrm":   helperLines("postremove.sh"),
	})

	for _, c := range []struct {
		name    string
		from    []string
		changed bool // an admin changed the old files
	}{
		{name: "from 1.9.1", from: []string{v191}},
		{name: "from 1.9.1, files changed", from: []string{v191}, changed: true},
		{name: "from 1.9.1 through 1.9.2", from: []string{v191, v192}},
		{name: "first install"},
	} {
		root := t.TempDir()
		admin := filepath.Join(root, "var/lib/dpkg")
		for _, d := range []string{"updates", "info"} {
			if err := os.MkdirAll(filepath.Join(admin, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(admin, "status"), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		dpkg := func(args ...string) string {
			cmd := exec.Command("dpkg", append([]string{"--root=" + root, "--force-not-root", "--force-script-chrootless", "--log=/dev/null"}, args...)...)
			cmd.Env = append(os.Environ(), "PATH=/usr/sbin:/usr/bin:/sbin:/bin")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s: dpkg %v: %v\n%s", c.name, args, err, out)
			}
			return string(out)
		}
		conffiles := func() string {
			out, err := exec.Command("dpkg-query", "--admindir="+admin, "-W", "-f=${Status}\n${Conffiles}\n", "roswell-vpn-gateway").CombinedOutput()
			if err != nil {
				t.Fatalf("%s: dpkg-query: %v\n%s", c.name, err, out)
			}
			return string(out)
		}
		for i, deb := range c.from {
			dpkg("-i", deb)
			if i == 0 && c.changed {
				for _, r := range removed {
					f, err := os.OpenFile(filepath.Join(root, r.path), os.O_APPEND|os.O_WRONLY, 0)
					if err != nil {
						t.Fatal(err)
					}
					fmt.Fprintln(f, "# an admin's line")
					f.Close()
				}
			}
		}
		dpkg("-i", cur)
		got := conffiles()
		if !strings.HasPrefix(got, "install ok installed\n") || !strings.Contains(got, " "+kept+" ") {
			t.Errorf("%s: %q", c.name, got)
		}
		for _, r := range removed {
			if strings.Contains(got, r.path) {
				t.Errorf("%s: dpkg still lists %s: %q", c.name, r.path, got)
			}
			for _, suffix := range []string{"", ".dpkg-remove", ".dpkg-backup"} {
				if _, err := os.Lstat(filepath.Join(root, r.path+suffix)); err == nil {
					t.Errorf("%s: %s%s is there", c.name, r.path, suffix)
				}
			}
			_, err := os.Lstat(filepath.Join(root, r.path+".dpkg-bak"))
			if c.changed != (err == nil) {
				t.Errorf("%s: %s.dpkg-bak there: %v", c.name, r.path, err == nil)
			}
		}
		// A purge takes the admin's copy away too.
		dpkg("--purge", "roswell-vpn-gateway")
		for _, r := range removed {
			if _, err := os.Lstat(filepath.Join(root, r.path+".dpkg-bak")); err == nil {
				t.Errorf("%s: %s.dpkg-bak is there after the purge", c.name, r.path)
			}
		}
	}
}
