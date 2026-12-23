// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package bgpopt

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// A Set in the configuration file is read through one of these types, one
// per scope, so that a setting that does not exist or a value out of
// range is an error where the file is read, as a misspelt field is.

type (
	InstanceSet   Set
	InstanceAFSet Set
	PeerSet       Set
	PeerAFSet     Set
	NetworkSet    Set
	AggregateSet  Set
	BFDSet        Set
	OSPFSet       Set
	OSPFAreaSet   Set
	OSPFIfSet     Set
	RouteMapSet   Set
)

func decode(scope Scope, n *yaml.Node, into *Set) error {
	raw := map[string]any{}
	if err := n.Decode(&raw); err != nil {
		return err
	}
	s, bad := Clean(scope, raw)
	if len(bad) > 0 {
		return fmt.Errorf("line %d: %s", n.Line, strings.Join(bad, "; "))
	}
	*into = s
	return nil
}

func (s *InstanceSet) UnmarshalYAML(n *yaml.Node) error {
	return decode(ScopeInstance, n, (*Set)(s))
}
func (s *InstanceAFSet) UnmarshalYAML(n *yaml.Node) error {
	return decode(ScopeInstanceAF, n, (*Set)(s))
}
func (s *BFDSet) UnmarshalYAML(n *yaml.Node) error      { return decode(ScopeBFD, n, (*Set)(s)) }
func (s *OSPFSet) UnmarshalYAML(n *yaml.Node) error     { return decode(ScopeOSPF, n, (*Set)(s)) }
func (s *OSPFAreaSet) UnmarshalYAML(n *yaml.Node) error { return decode(ScopeOSPFArea, n, (*Set)(s)) }
func (s *OSPFIfSet) UnmarshalYAML(n *yaml.Node) error   { return decode(ScopeOSPFIf, n, (*Set)(s)) }
func (s *RouteMapSet) UnmarshalYAML(n *yaml.Node) error { return decode(ScopeRouteMap, n, (*Set)(s)) }
func (s *PeerSet) UnmarshalYAML(n *yaml.Node) error     { return decode(ScopePeer, n, (*Set)(s)) }
func (s *PeerAFSet) UnmarshalYAML(n *yaml.Node) error   { return decode(ScopePeerAF, n, (*Set)(s)) }

// Entry reads an entry of a list that is either a plain value or a
// mapping with the value under key and settings beside it: it returns
// the value, whether it is enabled, and the settings.
func Entry(scope Scope, key string, n *yaml.Node) (value string, enabled bool, set Set, err error) {
	if n.Kind == yaml.ScalarNode {
		return n.Value, true, nil, nil
	}
	raw := map[string]any{}
	if err := n.Decode(&raw); err != nil {
		return "", false, nil, err
	}
	value, _ = raw[key].(string)
	delete(raw, key)
	enabled = true
	if e, ok := raw["enabled"]; ok {
		b, isBool := e.(bool)
		if !isBool {
			return "", false, nil, fmt.Errorf("line %d: enabled must be true or false", n.Line)
		}
		enabled = b
		delete(raw, "enabled")
	}
	set, bad := Clean(scope, raw)
	if len(bad) > 0 {
		return "", false, nil, fmt.Errorf("line %d: %s", n.Line, strings.Join(bad, "; "))
	}
	return value, enabled, set, nil
}

// EntryYAML is the reverse of Entry.
func EntryYAML(key, value string, enabled bool, set Set) any {
	if enabled && len(set) == 0 {
		return value
	}
	out := map[string]any{key: value}
	if !enabled {
		out["enabled"] = false
	}
	for k, v := range set {
		out[k] = v
	}
	return out
}
