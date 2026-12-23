// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package bundle is the gateway bundle (SPEC §8.10): one file that holds
// what a gateway is and has, so that other hardware can take its place,
// and which is the product's backup. It is encrypted with a passphrase
// the admin types: the file holds private keys and the admin accounts.
//
// The file: a first line that names the format, a line of JSON with what
// is needed to make the key (the salt and the number of rounds of
// PBKDF2-HMAC-SHA-512) and the nonce, then the content sealed with
// AES-256-GCM. The two lines are authenticated with the content, so a
// file changed anywhere does not open.
package bundle

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
)

const (
	magic = "ROSWELL-GATEWAY-BUNDLE-1\n"
	// Rounds is the work a guess at the passphrase costs.
	Rounds = 600000
	// MinPassphrase is the shortest passphrase that is taken.
	MinPassphrase = 12
	// MaxSize bounds a file that is read.
	MaxSize = 32 << 20
	// Version of the content.
	Version = 1
)

// Payload is what a bundle holds.
type Payload struct {
	Version  int    `json:"version"`
	Made     string `json:"made"`     // when, RFC 3339
	Release  string `json:"release"`  // the software that made it
	Hostname string `json:"hostname"` // of the gateway it was made on
	// UUID is the gateway's identity: the replacement takes it over.
	UUID string `json:"uuid"`
	// Config is the running configuration as it is stored, and its revision.
	Config         []byte `json:"config"`
	ConfigRevision int    `json:"config_revision"`
	// Accounts are the admin accounts, as the two members of a cluster
	// hand them to each other.
	Accounts []byte `json:"accounts"`
	// AccountKeys are their SSH keys (D362); a bundle of a release before
	// 1.12 has none.
	AccountKeys []byte `json:"account_keys,omitempty"`
	// PKI is the certificate store and the gateway's own CAs: path to content.
	PKI map[string][]byte `json:"pki"`
	// ClusterCA is the gateway's ClusterCA with its private key, PEM.
	ClusterCACert []byte `json:"cluster_ca_cert"`
	ClusterCAKey  []byte `json:"cluster_ca_key"`
	// Assets are the pictures of the login page that the configuration
	// names, by the SHA-256 of their content (D241).
	Assets map[string][]byte `json:"assets,omitempty"`
}

type header struct {
	KDF    string `json:"kdf"`
	Rounds int    `json:"rounds"`
	Salt   []byte `json:"salt"`
	Nonce  []byte `json:"nonce"`
}

// CheckPassphrase says whether a passphrase is long enough, in words.
func CheckPassphrase(pass string) error {
	if len(pass) < MinPassphrase {
		return fmt.Errorf("the passphrase must have at least %d characters", MinPassphrase)
	}
	return nil
}

func key(pass string, h header) ([]byte, error) {
	return pbkdf2.Key(sha512.New, pass, h.Salt, h.Rounds, 32)
}

// Seal writes a bundle.
func Seal(p Payload, pass string) ([]byte, error) {
	if err := CheckPassphrase(pass); err != nil {
		return nil, err
	}
	p.Version = Version
	plain, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	h := header{KDF: "pbkdf2-hmac-sha512", Rounds: Rounds, Salt: make([]byte, 16), Nonce: make([]byte, 12)}
	if _, err := rand.Read(h.Salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(h.Nonce); err != nil {
		return nil, err
	}
	hb, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	head := append([]byte(magic), append(hb, '\n')...)
	k, err := key(pass, h)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	return append(head, gcm.Seal(nil, h.Nonce, plain, head)...), nil
}

// ErrOpen is what a wrong passphrase and a changed file both give: the two
// cannot be told apart.
var ErrOpen = errors.New("the bundle does not open. The passphrase is wrong, or the file was changed or is damaged")

// Open reads a bundle.
func Open(data []byte, pass string) (*Payload, error) {
	if len(data) > MaxSize {
		return nil, errors.New("the file is too large to be a gateway bundle")
	}
	if !bytes.HasPrefix(data, []byte(magic)) {
		return nil, errors.New("the file is not a gateway bundle")
	}
	rest := data[len(magic):]
	nl := bytes.IndexByte(rest, '\n')
	if nl < 0 {
		return nil, errors.New("the file is not a complete gateway bundle")
	}
	var h header
	if err := json.Unmarshal(rest[:nl], &h); err != nil {
		return nil, errors.New("the file is not a complete gateway bundle")
	}
	if h.KDF != "pbkdf2-hmac-sha512" || h.Rounds < 100000 || h.Rounds > 10000000 || len(h.Salt) < 16 || len(h.Nonce) != 12 {
		return nil, errors.New("the gateway bundle has a format that this release cannot read")
	}
	head, sealed := data[:len(magic)+nl+1], rest[nl+1:]
	k, err := key(pass, h)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	plain, err := gcm.Open(nil, h.Nonce, sealed, head)
	if err != nil {
		return nil, ErrOpen
	}
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, fmt.Errorf("the gateway bundle was opened, but its content cannot be read: %w", err)
	}
	if p.Version != Version {
		return nil, fmt.Errorf("the gateway bundle has content of version %d. This release reads version %d", p.Version, Version)
	}
	return &p, nil
}
