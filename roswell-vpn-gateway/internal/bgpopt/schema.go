// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bgpopt

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Every setting of the routing daemon's BGP that the essentials do not
// cover is described once, in the table of this file (D211): its name in
// the configuration, its kind and limits, the words of its field on the
// pages, and the line it becomes in the routing daemon's configuration.
// The configuration keeps them as a Set; the checks, the text for the
// routing daemon and the forms are all made from the table.

// Scope says what a setting belongs to.
type Scope string

const (
	ScopeInstance   Scope = "instance"    // the BGP of one Virtual Router
	ScopeInstanceAF Scope = "instance-af" // the same, for IPv4 or for IPv6
	ScopePeer       Scope = "peer"        // a neighbor or a peer group: the session
	ScopePeerAF     Scope = "peer-af"     // a neighbor or a peer group, for IPv4 or for IPv6
	ScopeNetwork    Scope = "network"     // an announced network
	ScopeAggregate  Scope = "aggregate"   // an aggregate
	ScopeBFD        Scope = "bfd"         // a BFD profile (Routing Profiles)
	ScopeOSPF       Scope = "ospf"        // the OSPF of one Virtual Router, OSPFv2 and OSPFv3
	ScopeOSPFArea   Scope = "ospf-area"   // an OSPF area
	ScopeOSPFIf     Scope = "ospf-if"     // an interface in OSPF
	ScopeRouteMap   Scope = "route-map"   // one rule of a route map (D227)
)

// Kind is the kind of value of a setting.
type Kind int

const (
	Bool Kind = iota // off unless ticked
	Tri              // as the routing daemon has it, or on, or off
	Int
	Enum
	Text
	Ref  // the name of another object: Opt.Ref says of what kind
	List // several words: numbers, or names when Opt.Ref is set
)

// Kinds of object a setting can name.
const (
	RefRouteMap   = "route-map"
	RefPrefixList = "prefix-list"
	RefVR         = "virtual-router"
	RefBFD        = "bfd-profile"
	// Lists that only BGP has (D227).
	RefASPath         = "as-path-list"
	RefCommunity      = "community-list"
	RefLargeCommunity = "large-community-list"
	RefExtCommunity   = "extcommunity-list"
)

// Choice is one value of an Enum.
type Choice struct{ Value, Label string }

// Opt is one setting.
type Opt struct {
	Scope        Scope
	Tab, Section string
	Key          string
	Kind         Kind
	Min, Max     int64
	Choices      []Choice
	Ref          string
	Label, Hint  string
	Empty        string // what an empty field means, shown in the field
	// Words: a Text that may hold spaces. BGP: only BGP knows what the
	// setting is about (a rule of a route map, D227).
	Words, BGP bool
	// Hidden: the pages do not offer the setting (D258). A configuration
	// that has it keeps it, and it is written to the routing daemon.
	Hidden bool
	// When names another setting of the same Set that must be set for
	// this one to mean anything; the page shows it beneath that one.
	When string
	// FRR is the routing daemon's line: as it is for a Bool or Tri, with
	// one %v for the others. The lines of a neighbor are written without
	// "neighbor <address>". Empty: the line is made by Lines, or by the
	// setting named in When.
	FRR   string
	Lines func(s Set, name func(kind, value string) string) []string
	// For OSPF, FRR and Lines are the lines of OSPFv2, FRR6 and Lines6
	// those of OSPFv3; a setting with neither is OSPFv2 only, one without
	// FRR and Lines is OSPFv3 only.
	FRR6   string
	Lines6 func(s Set, name func(kind, value string) string) []string
}

// V6Only and V4Only report a setting that only one of the two versions
// of OSPF has.
func (o *Opt) V4Only() bool {
	return o.FRR6 == "" && o.Lines6 == nil && (o.FRR != "" || o.Lines != nil)
}
func (o *Opt) V6Only() bool {
	return o.FRR == "" && o.Lines == nil && (o.FRR6 != "" || o.Lines6 != nil)
}

// Set holds the settings that are set, by key. Values are bool, int64,
// string or []string.
type Set map[string]any

var (
	table  []Opt
	byKey  = map[Scope]map[string]*Opt{}
	closed bool
)

func add(scope Scope, tab, section string, opts ...Opt) {
	for _, o := range opts {
		o.Scope, o.Tab, o.Section = scope, tab, section
		table = append(table, o)
	}
}

func index() {
	if closed {
		return
	}
	closed = true
	for i := range table {
		o := &table[i]
		if byKey[o.Scope] == nil {
			byKey[o.Scope] = map[string]*Opt{}
		}
		if byKey[o.Scope][o.Key] != nil {
			panic("bgpopt: " + string(o.Scope) + " has " + o.Key + " twice")
		}
		byKey[o.Scope][o.Key] = o
	}
}

// Options returns the settings of a scope, in the order of the pages.
func Options(scope Scope) []*Opt {
	index()
	var out []*Opt
	for i := range table {
		if table[i].Scope == scope {
			out = append(out, &table[i])
		}
	}
	return out
}

// Find returns one setting.
func Find(scope Scope, key string) *Opt {
	index()
	return byKey[scope][key]
}

// Count returns how many settings the table describes.
func Count() int { return len(table) }

func yes(key, label, frr, hint string) Opt {
	return Opt{Key: key, Kind: Bool, Label: label, FRR: frr, Hint: hint}
}
func tri(key, label, frr, hint string) Opt {
	return Opt{Key: key, Kind: Tri, Label: label, FRR: frr, Hint: hint}
}
func num(key, label string, min, max int64, frr, empty, hint string) Opt {
	return Opt{Key: key, Kind: Int, Label: label, Min: min, Max: max, FRR: frr, Empty: empty, Hint: hint}
}
func pick(key, label string, choices []Choice, frr, hint string) Opt {
	return Opt{Key: key, Kind: Enum, Label: label, Choices: choices, FRR: frr, Hint: hint}
}
func ref(key, label, kind, frr, empty, hint string) Opt {
	return Opt{Key: key, Kind: Ref, Ref: kind, Label: label, FRR: frr, Empty: empty, Hint: hint}
}
func text(key, label, frr, empty, hint string) Opt {
	return Opt{Key: key, Kind: Text, Label: label, FRR: frr, Empty: empty, Hint: hint}
}
func (o Opt) when(key string) Opt { o.When = key; return o }

// hidden keeps the setting off the pages (D258).
func (o Opt) hidden() Opt { o.Hidden = true; return o }

// both gives a setting the same line in OSPFv3 as in OSPFv2; v6 gives
// it another, or the only one.
func (o Opt) both() Opt          { o.FRR6, o.Lines6 = o.FRR, o.Lines; return o }
func (o Opt) v6(line string) Opt { o.FRR6 = line; return o }

// v6lines gives a setting of OSPF its own lines for OSPFv3.
func (o Opt) v6lines(f func(Set, func(kind, value string) string) []string) Opt {
	o.Lines6 = f
	return o
}
func (o Opt) by(f func(s Set, name func(kind, value string) string) []string) Opt {
	o.Lines, o.FRR = f, ""
	return o
}

// Bool reports a Bool that is ticked.
func (s Set) Bool(key string) bool { b, _ := s[key].(bool); return b }

// Has reports whether a setting is set.
func (s Set) Has(key string) bool { _, ok := s[key]; return ok }

// Int returns a number and whether it is set.
func (s Set) Int(key string) (int64, bool) { n, ok := s[key].(int64); return n, ok }

// Str returns a text, a choice or a name; "" when it is not set.
func (s Set) Str(key string) string { v, _ := s[key].(string); return v }

// Strs returns a list.
func (s Set) Strs(key string) []string { v, _ := s[key].([]string); return v }

// Tri returns "on", "off" or "" of a Tri.
func (s Set) Tri(key string) string {
	if b, ok := s[key].(bool); ok {
		if b {
			return "on"
		}
		return "off"
	}
	return ""
}

// Show returns a value as it is written in a field of a page.
func (s Set) Show(key string) string {
	switch v := s[key].(type) {
	case int64:
		return strconv.FormatInt(v, 10)
	case string:
		return v
	case []string:
		return strings.Join(v, " ")
	}
	return ""
}

func toInt(v any) (int64, bool) {
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		return int64(n), true
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil {
			return i, true
		}
	}
	return 0, false
}

func toList(v any) ([]string, bool) {
	switch l := v.(type) {
	case []string:
		return l, true
	case string:
		return strings.FieldsFunc(l, func(c rune) bool { return c == ' ' || c == ',' || c == '\n' || c == '\r' || c == '\t' }), true
	case []any:
		var out []string
		for _, e := range l {
			switch x := e.(type) {
			case string:
				out = append(out, x)
			default:
				n, ok := toInt(x)
				if !ok {
					return nil, false
				}
				out = append(out, strconv.FormatInt(n, 10))
			}
		}
		return out, true
	}
	return nil, false
}

// Clean returns the Set with every value in the form of its kind, as
// read from a file, from the API or from a form, and what is wrong with
// it, in words. A value that says nothing (an unticked Bool, an empty
// text) is left out.
func Clean(scope Scope, in map[string]any) (Set, []string) {
	index()
	out := Set{}
	var bad []string
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := in[k]
		o := byKey[scope][k]
		if o == nil {
			if why, was := removed[k]; was {
				bad = append(bad, fmt.Sprintf("%q was a setting before, but it was removed: %s", k, why))
				continue
			}
			bad = append(bad, fmt.Sprintf("%q is not a setting here", k))
			continue
		}
		if v == nil {
			continue
		}
		switch o.Kind {
		case Bool:
			b, ok := v.(bool)
			if !ok {
				bad = append(bad, fmt.Sprintf("%s: the value must be true or false", o.Label))
			} else if b {
				out[k] = true
			}
		case Tri:
			b, ok := v.(bool)
			if s, isStr := v.(string); isStr {
				b, ok = s == "on", s == "on" || s == "off"
				if s == "" {
					continue
				}
			}
			if !ok {
				bad = append(bad, fmt.Sprintf("%s: the value must be on or off, or must not be set", o.Label))
			} else {
				out[k] = b
			}
		case Int:
			if s, isStr := v.(string); isStr && strings.TrimSpace(s) == "" {
				continue
			}
			n, ok := toInt(v)
			if !ok || n < o.Min || n > o.Max {
				bad = append(bad, fmt.Sprintf("%s: the value must be a number from %d to %d", o.Label, o.Min, o.Max))
			} else {
				out[k] = n
			}
		case Enum:
			s, ok := v.(string)
			if s == "" && ok {
				continue
			}
			found := false
			for _, c := range o.Choices {
				found = found || c.Value == s
			}
			if !ok || !found {
				bad = append(bad, fmt.Sprintf("%s: %q is not one of the available values", o.Label, fmt.Sprint(v)))
			} else {
				out[k] = s
			}
		case Text, Ref:
			s, ok := v.(string)
			s = strings.TrimSpace(s)
			switch {
			case !ok || len(s) > 120 || strings.ContainsAny(s, "\r\n"):
				bad = append(bad, fmt.Sprintf("%s: the value must be one line of 120 characters or fewer", o.Label))
			case s != "" && o.Key != "shutdown_message" && !o.Words && strings.ContainsAny(s, " \t"):
				bad = append(bad, fmt.Sprintf("%s: the value must not contain spaces", o.Label))
			case s != "":
				out[k] = s
			}
		case List:
			l, ok := toList(v)
			if !ok {
				bad = append(bad, fmt.Sprintf("%s: the value must be a list", o.Label))
				continue
			}
			for _, e := range l {
				if o.Ref == "" {
					if n, err := strconv.ParseInt(e, 10, 64); err != nil || n < o.Min || n > o.Max {
						bad = append(bad, fmt.Sprintf("%s: the values must be numbers from %d to %d", o.Label, o.Min, o.Max))
						ok = false
						break
					}
				}
			}
			if ok && len(l) > 0 {
				out[k] = l
			}
		}
	}
	// A setting that hangs on another says nothing without it.
	for _, k := range keys {
		if o := byKey[scope][k]; o != nil && o.When != "" && out.Has(k) && !out.Has(o.When) {
			bad = append(bad, fmt.Sprintf("%s is set without %s", o.Label, byKey[scope][o.When].Label))
		}
	}
	for _, c := range checks[scope] {
		if msg := c(out); msg != "" {
			bad = append(bad, msg)
		}
	}
	if len(out) == 0 {
		return nil, bad
	}
	return out, bad
}

// Refs returns the objects a Set names: kind and name of each.
func Refs(scope Scope, s Set) [][2]string {
	var out [][2]string
	for _, o := range Options(scope) {
		if o.Ref == "" || !s.Has(o.Key) {
			continue
		}
		if o.Kind == List {
			for _, n := range s.Strs(o.Key) {
				out = append(out, [2]string{o.Ref, n})
			}
		} else {
			out = append(out, [2]string{o.Ref, s.Str(o.Key)})
		}
	}
	return out
}

// Render returns the routing daemon's lines for a Set, without indent and,
// for a neighbor, without "neighbor <address>". name gives the routing
// daemon's name of an object the admin named (a route map has one per
// family).
func Render(scope Scope, s Set, name func(kind, value string) string) []string {
	return render(scope, s, name, false)
}

// Render6 is Render for OSPFv3.
func Render6(scope Scope, s Set, name func(kind, value string) string) []string {
	return render(scope, s, name, true)
}

func render(scope Scope, s Set, name func(kind, value string) string, v6 bool) []string {
	if len(s) == 0 {
		return nil
	}
	if name == nil {
		name = func(_, v string) string { return v }
	}
	var out []string
	for _, o := range Options(scope) {
		frr, lines := o.FRR, o.Lines
		if v6 {
			frr, lines = o.FRR6, o.Lines6
		}
		if lines != nil {
			out = append(out, lines(s, name)...)
			continue
		}
		if frr == "" || !s.Has(o.Key) {
			continue
		}
		switch o.Kind {
		case Bool:
			out = append(out, frr)
		case Tri:
			if s.Bool(o.Key) {
				out = append(out, frr)
			} else {
				out = append(out, "no "+frr)
			}
		case Int:
			n, _ := s.Int(o.Key)
			out = append(out, fmt.Sprintf(frr, n))
		case Enum, Text:
			out = append(out, fmt.Sprintf(frr, s.Str(o.Key)))
		case Ref:
			out = append(out, fmt.Sprintf(frr, name(o.Ref, s.Str(o.Key))))
		case List:
			l := s.Strs(o.Key)
			if o.Ref != "" {
				for _, e := range l {
					out = append(out, fmt.Sprintf(frr, name(o.Ref, e)))
				}
			} else {
				out = append(out, fmt.Sprintf(frr, strings.Join(l, " ")))
			}
		}
	}
	return out
}

var checks = map[Scope][]func(Set) string{}

func check(scope Scope, f func(Set) string) { checks[scope] = append(checks[scope], f) }

// removed are settings the product had and took out, with the reason, so
// that a configuration that still has one says why it is refused.
var removed = map[string]string{
	"import_vrf":           "a Virtual Router does not import the routes of a different Virtual Router. Virtual Routers are kept separate (D257)",
	"import_vrf_route_map": "a Virtual Router does not import the routes of a different Virtual Router. Virtual Routers are kept separate (D257)",
}
