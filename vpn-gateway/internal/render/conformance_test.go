// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package render

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/model"
)

// The language-independent conformance suite (SPEC §11): every
// <case>.model.yaml must render to <case>.expected.conf (and
// .expected.secrets.conf) byte for byte, ignoring leading "# DRAFT" /
// "# VERIFIED" lines. Set UPDATE_CONFORMANCE=1 to rewrite the expected files
// from the renderer (then review the diff before committing).
const confDir = "../../conformance"

func stripMeta(s string) string {
	var keep []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "# DRAFT") || strings.HasPrefix(l, "# VERIFIED") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "\n")
}

func metaLines(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	var keep []string
	for _, l := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(l, "# DRAFT") || strings.HasPrefix(l, "# VERIFIED") {
			keep = append(keep, l)
		}
	}
	if len(keep) == 0 {
		return ""
	}
	return strings.Join(keep, "\n") + "\n"
}

func TestConformance(t *testing.T) {
	cases, _ := filepath.Glob(filepath.Join(confDir, "*.model.yaml"))
	if len(cases) < 5 {
		t.Fatalf("found %d conformance cases", len(cases))
	}
	update := os.Getenv("UPDATE_CONFORMANCE") != ""
	for _, c := range cases {
		name := strings.TrimSuffix(filepath.Base(c), ".model.yaml")
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(c)
			if err != nil {
				t.Fatal(err)
			}
			m, err := model.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			files, errs := renderAll(m)
			if len(errs) > 0 {
				t.Fatalf("render errors: %v", errs)
			}
			if len(files) != 1 {
				t.Fatalf("rendered %d files, every case expects exactly 1", len(files))
			}
			f := files[0]
			pairs := []struct{ path, got string }{{filepath.Join(confDir, name+".expected.conf"), f.Conf}}
			if f.Secrets != "" {
				pairs = append(pairs, struct{ path, got string }{filepath.Join(confDir, name+".expected.secrets.conf"), f.Secrets})
			} else if _, err := os.Stat(filepath.Join(confDir, name+".expected.secrets.conf")); err == nil {
				t.Errorf("no secrets rendered, but %s.expected.secrets.conf exists", name)
			}
			for _, pair := range pairs {
				if update {
					if err := os.WriteFile(pair.path, []byte(metaLines(pair.path)+pair.got), 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(pair.path)
				if err != nil {
					t.Fatal(err)
				}
				if stripMeta(string(want)) != pair.got {
					t.Errorf("%s differs:\n%s", filepath.Base(pair.path), diffText(stripMeta(string(want)), pair.got))
				}
			}
		})
	}
}

// renderAll renders every gateway of m that generates a file.
func renderAll(m *model.Model) (files []File, errs map[string]error) {
	errs = map[string]error{}
	for _, g := range m.Gateways {
		f, err := VPN(m, g.Name)
		switch {
		case errors.Is(err, ErrNoConfig):
		case err != nil:
			errs[g.Name] = err
		default:
			files = append(files, f)
		}
	}
	return files, errs
}

// diffText shows the lines that differ, with their numbers.
func diffText(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	var sb strings.Builder
	for i := 0; i < len(al) || i < len(bl); i++ {
		var x, y string
		if i < len(al) {
			x = al[i]
		}
		if i < len(bl) {
			y = bl[i]
		}
		if x != y {
			fmt.Fprintf(&sb, "%d -%s\n%d +%s\n", i+1, x, i+1, y)
		}
	}
	return sb.String()
}
