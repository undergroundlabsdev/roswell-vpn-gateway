// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package sshkey

import (
	"strings"
	"testing"
)

// Public keys made for these tests; their private keys were thrown away.
const (
	ed25519Key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxw alice@laptop"
	ecdsaKey   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJec= bob ecdsa"
	p521Key    = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAC5SYV4guSy/gDBc3rdYYvziFleIzRuzrQ5ZOVPvzbVEWJBEcYMfsFHlSi4++oW5VF3/5+SlKuyhK/cCTqbpNpP3QDQL8fX/jUpqygVdrH85Gpd2/VfVOaIg6K2jcYeiM6a0K+kfvlOxOxdoCVMnE0pRx6BO+mwyJROcE4LEH07pvh5vw=="
	rsaKey     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC/6mx9NdGANfb80PLzwxcfpi2Yxu57GGUY6hORSEf151+DS6bZLfWpBszueReUWtMt8VKxANAdKIWka6RukKat2QKazCBXaOesZP0fuEIdFwN00Zd65bpF86TBIXFH1Ead7JzfCbx6Dm/xUhDEGXUSkC71rjzs4H411MVf1qlPhI31xd0zaVhUmoGrcpFJFZU/UuwtIsbt53LJUr6oYmlPY9C0lMcPihX/csMADXbPHM07a5quPP2PM4wQVzEaJGcnQ4fi5aO/RiWQnANyO70eVGH8EL+SVavyIhIg+addsVPIUiUPHQSb8ICDUg0nEBBL4BlwX5t9xmEYaKlrto91Fq+MkaysTXrV2c36QnQZjn9nIHFDM0bQ1fCvtZr9bwMrcR6BEELnVLhGPneFZ921RlMF0SGkmsalHyz0NDlB9oe3pYThVELlNbIKuM28k9Kb1TrLJskbk6WrN91372/rL6K2HJlWuNQG0XtTRiADvP8O1Pj9+iPcD3e4+IuM8VU= rsa3072"
	rsa2048    = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCwdRL3OdKpTOaDEubNMfvbp+g6Rx3tMmy3RbtOb7QMtktTgFqR0JeMst7JG0gKEywOZVMzZjrTnX1Nmyo9FOfJx3h4YW+TabCXqAm5XdezZdgX/A/Q8hrkAHiE32YzkYIIqU7NtXkmSsKRdQBq1Twy99KD2A7JR4LUdCBZFhGiGKLb08fop8py6ZfK903UxxmuZH2Q4RTYs4XhITAj/Tj+Ln6wd6x1albLjDBQ6glJ4ZFkMRHbxUjJRbMkbG1LhI8+7eUdkuotPNv1evfYTDEzn9xqILOkgy0H5RRaZb+maLsNAmdNQxoc0Qw6Mk6MmUrGCc1BZlD0C8KeRdrNJBcb old"
	skKey      = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxwAAAABHNzaDo= token"
	skECDSA    = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJecAAAAEc3NoOg=="
)

func TestKeysThatAreTaken(t *testing.T) {
	for line, want := range map[string][2]string{
		ed25519Key: {"Ed25519", "alice@laptop"}, ecdsaKey: {"ECDSA P-256", "bob ecdsa"}, p521Key: {"ECDSA P-521", ""},
		rsaKey: {"RSA, 3072 bits", "rsa3072"}, skKey: {"Ed25519, on a security key", "token"}, skECDSA: {"ECDSA P-256, on a security key", ""},
	} {
		k, err := Parse("  " + line + "\n")
		if err != nil || k.What != want[0] || k.Comment != want[1] {
			t.Errorf("%.40s: %+v %v", line, k, err)
		}
		if strings.Join(strings.Fields(line)[:2], " ") != k.Text() {
			t.Errorf("written again as %s", k.Text())
		}
	}
	// As "ssh-keygen -l" shows it.
	if k, _ := Parse(ed25519Key); k.Fingerprint() != "SHA256:a96xwy/1mxCkzh3a8nYle8f7Mg1H4L0hTxRb+1xta8I" {
		t.Error(k.Fingerprint())
	}
}

func TestWhatIsRefused(t *testing.T) {
	for name, c := range map[string][2]string{
		"nothing":            {" ", "paste the public key"},
		"a private key":      {"-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----", "private key"},
		"a PEM private key":  {"-----BEGIN RSA PRIVATE KEY-----", "private key"},
		"PuTTY's file":       {"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none", "private key"},
		"the SSH2 form":      {"---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n---- END SSH2 PUBLIC KEY ----", "one-line form"},
		"two keys":           {ed25519Key + "\n" + ecdsaKey, "one public key"},
		"options":            {`command="/bin/sh" ` + ed25519Key, "options"},
		"an option":          {"no-pty " + ed25519Key, "options"},
		"short RSA":          {rsa2048, "2048 bits is too weak"},
		"DSA":                {"ssh-dss AAAAB3NzaC1kc3MAAACBAP", "too weak"},
		"a certificate":      {"ssh-ed25519-cert-v01@openssh.com AAAA", "certificate"},
		"an unknown type":    {"ssh-something-new AAAA", "ssh-something-new are not taken"},
		"no key":             {"ssh-ed25519", "missing"},
		"cut short":          {ed25519Key[:60], "not whole"},
		"another type":       {"ssh-rsa " + strings.Fields(ed25519Key)[1], "not whole"},
		"more after the key": {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIc6a50JF5e8LG5NEUhO3AbC5DHlq1rXV7xkgDnShrxweA==", "not whole"},
		"off the curve":      {"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJsRgEd92pGkHToTQ4uWyBQpTmYGs6bbfWDZWFqCVrO09c7oLrb91jt3Xp4uTtQ2Scis7/tvEmZvMfV7aXQKJeY=", "not whole"},
		"a word":             {"hello there", "not a public key"},
		"too long":           {"ssh-ed25519 " + strings.Repeat("A", MaxLine), "too long"},
	} {
		if k, err := Parse(c[0]); err == nil || !strings.Contains(err.Error(), c[1]) {
			t.Errorf("%s: %+v %v", name, k, err)
		}
	}
}

// A comment comes from outside and is shown and written to files: one line
// of printable characters.
func TestComment(t *testing.T) {
	if c := Comment("a\tb\x1b[31m \u202e c\r\nd"); strings.ContainsAny(c, "\x1b\u202e\r\n\t") || c != "a b[31m c d" {
		t.Errorf("%q", c)
	}
	if c := Comment(strings.Repeat("é", 500)); len([]rune(c)) != MaxComment {
		t.Errorf("%d characters", len([]rune(c)))
	}
}

func TestParseFile(t *testing.T) {
	file := "# my keys\n\n" + ed25519Key + "\n" + `from="10.0.0.1" ` + ecdsaKey + "\n" + rsa2048 + "\r\n" + ed25519Key + " again\n" + rsaKey
	keys, skipped := ParseFile([]byte(file))
	if len(keys) != 2 || keys[0].Comment != "alice@laptop" || keys[1].Comment != "rsa3072" {
		t.Errorf("%+v", keys)
	}
	if len(skipped) != 2 || skipped[0].Line != 4 || skipped[1].Line != 5 || !strings.Contains(skipped[0].Why, "options") {
		t.Errorf("%+v", skipped)
	}
}
