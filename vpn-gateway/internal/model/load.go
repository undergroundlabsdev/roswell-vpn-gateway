// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package model

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// ErrNewerSchema means the file was written by a newer version of the tool.
var ErrNewerSchema = errors.New("model file has a newer schema_version than this build supports")

// New returns an empty model with the built-in profiles.
func New() *Model {
	m := &Model{SchemaVersion: SchemaVersion}
	m.AddBuiltins()
	return m
}

// Parse reads a model from YAML. Unknown keys are kept only under "x-"
// (SPEC §2.2); any other unknown key is an error, which catches typos.
func Parse(data []byte) (*Model, error) {
	var m Model
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("model file: %w", err)
	}
	for k := range m.Extra {
		if !strings.HasPrefix(k, "x-") {
			return nil, fmt.Errorf("model file: unknown key %q (extensions must start with \"x-\")", k)
		}
	}
	if m.SchemaVersion == 0 {
		return nil, errors.New("model file: schema_version is missing")
	}
	if m.SchemaVersion > SchemaVersion {
		return &m, fmt.Errorf("%w (file %d, supported %d)", ErrNewerSchema, m.SchemaVersion, SchemaVersion)
	}
	m.MigrateBuiltinNames() // before the built-ins exist, so only the file's own profiles count
	m.AddBuiltins()
	return &m, nil
}

// Marshal writes the model as YAML. Built-in profiles are not written.
func (m *Model) Marshal() ([]byte, error) {
	c := m.Clone()
	c.SchemaVersion = SchemaVersion
	c.IKEProfiles = nil
	for _, p := range m.IKEProfiles {
		if !p.Builtin {
			c.IKEProfiles = append(c.IKEProfiles, p)
		}
	}
	c.IPsecProfiles = nil
	for _, p := range m.IPsecProfiles {
		if !p.Builtin {
			c.IPsecProfiles = append(c.IPsecProfiles, p)
		}
	}
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(c); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Clone returns a deep copy (via YAML, which every field round-trips through),
// keeping the built-in flags.
func (m *Model) Clone() *Model {
	data, err := yaml.Marshal(m)
	if err != nil {
		panic(err) // every field is plain data
	}
	var c Model
	if err := yaml.Unmarshal(data, &c); err != nil {
		panic(err)
	}
	for i := range c.IKEProfiles {
		c.IKEProfiles[i].Builtin = m.IKEProfiles[i].Builtin
	}
	for i := range c.IPsecProfiles {
		c.IPsecProfiles[i].Builtin = m.IPsecProfiles[i].Builtin
	}
	return &c
}
