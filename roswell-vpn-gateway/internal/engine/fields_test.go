// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package engine

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"roswell-vpn-gateway/internal/config"
)

// No text an admin types reaches a daemon's configuration unchecked (S2,
// D296). Every text value of the lab's whole configuration is given, in
// turn, a line break and a section of its own after it. Validation must
// refuse the configuration, or nothing given to the operating system may
// have that section at the start of a line, and the commit must not fail
// when it is applied: a field that reaches a file with no validator, as
// the IKE identities did (H2, D293), fails here whatever the field and
// whatever the file.
func TestNoTextFieldBreaksOutOfItsLine(t *testing.T) {
	const marker = "INJECTED-BY-TEST"
	dir := filepath.Join("testdata", "releases", "1.3.0")
	text, err := os.ReadFile(filepath.Join(dir, "shared.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	peers := map[string]string{}
	if b, err := os.ReadFile(filepath.Join(dir, "peers.json")); err == nil {
		if err := json.Unmarshal(b, &peers); err != nil {
			t.Fatal(err)
		}
	}
	parse := func() *config.Shared {
		s, err := config.ParseShared(text)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	base := parse()
	paths := textPaths(reflect.ValueOf(base).Elem(), nil)
	if len(paths) < 200 {
		t.Fatalf("only %d text values found: the walk is broken", len(paths))
	}
	var leaks []string
	refused := 0
	for _, p := range paths {
		s := parse()
		p.set(reflect.ValueOf(s).Elem(), func(old string) string { return old + "\n" + marker + " {" })
		accepted := false
		// As vgwd has it at a commit: the file written and read back,
		// checked as every member sees it.
		changed, err := s.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		for i, g := range s.Gateways {
			c, err := config.ParseFor(changed, g.UUID, g.Name)
			if err != nil || len(c.ValidateAll()) != 0 {
				continue
			}
			accepted = true
			// The machine's own state is found by the member's name as
			// recorded.
			out, timeText, err := commitOutput(t, c, base.Gateways[i].Name, dir, peers)
			if err != nil {
				// Safe, but late: validation is where a value is refused,
				// with words the admin can act on.
				leaks = append(leaks, fmt.Sprintf("%s (gateway %s): accepted by validation, refused when applied: %v", p, g.Name, err))
				continue
			}
			for _, l := range strings.Split(out+"\n"+timeText, "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), marker) {
					leaks = append(leaks, fmt.Sprintf("%s (gateway %s): %q", p, g.Name, l))
					break
				}
			}
		}
		if !accepted {
			refused++
		}
	}
	t.Logf("%d text values; %d refused by validation", len(paths), refused)
	for i, l := range leaks {
		if i == 40 {
			t.Errorf("and %d more", len(leaks)-i)
			break
		}
		t.Errorf("not refused by validation: %s", l)
	}
}

// path is the way from a configuration to one of its text values.
type path []step

type step struct {
	kind  int // what the step goes into
	field string
	index int
	key   reflect.Value
}

const (
	inField = iota
	inSlice
	mapValue
	mapKey
)

func (p path) String() string {
	var b strings.Builder
	for _, s := range p {
		switch s.kind {
		case inField:
			b.WriteString("." + s.field)
		case inSlice:
			fmt.Fprintf(&b, "[%d]", s.index)
		case mapValue:
			fmt.Fprintf(&b, "[%q]", s.key.String())
		case mapKey:
			fmt.Fprintf(&b, " key %q", s.key.String())
		}
	}
	return b.String()
}

// set gives the text value at p under v the value change makes of it.
func (p path) set(v reflect.Value, change func(string) string) {
	for v.Kind() == reflect.Pointer || (v.Kind() == reflect.Interface && v.Elem().Kind() != reflect.String) {
		v = v.Elem()
	}
	if len(p) == 0 {
		if v.Kind() == reflect.Interface {
			v.Set(reflect.ValueOf(change(v.Elem().String())))
			return
		}
		v.SetString(change(v.String()))
		return
	}
	s, rest := p[0], p[1:]
	switch s.kind {
	case inField:
		rest.set(v.FieldByName(s.field), change)
	case inSlice:
		rest.set(v.Index(s.index), change)
	case mapValue:
		cp := reflect.New(v.Type().Elem()).Elem()
		cp.Set(v.MapIndex(s.key))
		rest.set(cp, change)
		v.SetMapIndex(s.key, cp)
	case mapKey:
		val := v.MapIndex(s.key)
		v.SetMapIndex(s.key, reflect.Value{})
		nk := reflect.New(v.Type().Key()).Elem()
		nk.SetString(change(s.key.String()))
		v.SetMapIndex(nk, val)
	}
}

// textPaths lists every text value under v: fields, slice elements, map
// keys and map values of string kind.
func textPaths(v reflect.Value, at path) []path {
	more := func(s step) path { return append(append(path{}, at...), s) }
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if v.IsNil() {
			return nil
		}
		return textPaths(v.Elem(), at)
	case reflect.String:
		return []path{append(path{}, at...)}
	case reflect.Struct:
		var out []path
		for i := 0; i < v.NumField(); i++ {
			if f := v.Type().Field(i); f.IsExported() {
				out = append(out, textPaths(v.Field(i), more(step{kind: inField, field: f.Name}))...)
			}
		}
		return out
	case reflect.Slice, reflect.Array:
		var out []path
		for i := 0; i < v.Len(); i++ {
			out = append(out, textPaths(v.Index(i), more(step{kind: inSlice, index: i}))...)
		}
		return out
	case reflect.Map:
		var out []path
		keys := v.MapKeys()
		sort.Slice(keys, func(i, j int) bool { return fmt.Sprint(keys[i]) < fmt.Sprint(keys[j]) })
		for _, k := range keys {
			if k.Kind() == reflect.String {
				out = append(out, more(step{kind: mapKey, key: k}))
			}
			out = append(out, textPaths(v.MapIndex(k), more(step{kind: mapValue, key: k}))...)
		}
		return out
	}
	return nil
}
