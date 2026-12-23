// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package sshkey reads the public keys an admin logs in over SSH with
// (D362): one line as OpenSSH writes it, type, key and comment. It takes
// the kinds that are strong today and says in words what is wrong with
// anything else.
package sshkey

import (
	"bytes"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"unicode"
)

const (
	// MinRSA is the fewest bits an RSA key may have.
	MinRSA = 3072
	maxRSA = 16384
	// MaxLine bounds what is read as a key; an RSA key of 16384 bits has
	// about 2800 characters.
	MaxLine = 8 << 10
	// MaxComment is how much of a comment is kept.
	MaxComment = 100
)

// Key is one public key.
type Key struct {
	Type    string
	Blob    []byte // as SSH sends it
	Comment string // the key's name, for people
	What    string // "Ed25519", "RSA, 3072 bits", ...
}

// Text is the key as OpenSSH writes it, without the comment.
func (k Key) Text() string { return k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob) }

// Fingerprint is what "ssh-keygen -l" and OpenSSH's log show.
func (k Key) Fingerprint() string {
	h := sha256.Sum256(k.Blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// Comment makes text from outside a comment: one line of what can be
// printed, not longer than MaxComment.
func Comment(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case r == unicode.ReplacementChar || !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > MaxComment {
		s = string(r[:MaxComment])
	}
	return s
}

// The kinds that are taken, and the curve of those that have one.
var kinds = map[string]string{
	"ssh-ed25519":                        "",
	"ssh-rsa":                            "",
	"ecdsa-sha2-nistp256":                "nistp256",
	"ecdsa-sha2-nistp384":                "nistp384",
	"ecdsa-sha2-nistp521":                "nistp521",
	"sk-ssh-ed25519@openssh.com":         "",
	"sk-ecdsa-sha2-nistp256@openssh.com": "nistp256",
}

// Kinds names the kinds that are taken, for a person.
const Kinds = "Ed25519, ECDSA, RSA of 3072 bits or more, or a key on a security key (FIDO)"

var (
	errPrivate = errors.New("this is a private key. A private key must never leave your computer. Give the public key: the one line in the file with a name that ends in .pub")
	errOne     = errors.New("give only one public key, on one line")
)

// looksLikeType reports whether a word is the type of some key, of those
// that are taken or not.
func looksLikeType(w string) bool {
	if _, ok := kinds[w]; ok {
		return true
	}
	for _, p := range []string{"ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-", "webauthn-sk-"} {
		if strings.HasPrefix(w, p) {
			return true
		}
	}
	return false
}

// Parse reads one public key, "ssh-ed25519 AAAA... comment".
func Parse(text string) (Key, error) {
	text = strings.TrimSpace(text)
	switch {
	case text == "":
		return Key{}, errors.New("paste the public key: one line that begins with ssh-ed25519, ssh-rsa or ecdsa-sha2-")
	case strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, "PuTTY-User-Key-File"):
		return Key{}, errPrivate
	case strings.Contains(text, "BEGIN SSH2 PUBLIC KEY"):
		return Key{}, errors.New("this is the SSH2 format of a public key. Give the one-line format. \"ssh-keygen -i -f <file>\" prints it, and PuTTYgen shows it as \"Public key for pasting into OpenSSH\"")
	case strings.Contains(text, "BEGIN PUBLIC KEY"), strings.Contains(text, "BEGIN CERTIFICATE"):
		return Key{}, errors.New("this is not an SSH public key. Give the one line that begins with ssh-ed25519, ssh-rsa or ecdsa-sha2-")
	case strings.ContainsAny(text, "\r\n"):
		return Key{}, errOne
	case len(text) > MaxLine:
		return Key{}, errors.New("this is too long to be a public key")
	}
	f := strings.Fields(text)
	if !looksLikeType(f[0]) {
		for _, w := range f[1:] {
			if looksLikeType(w) {
				return Key{}, errors.New("options before the key are not taken. Give only the key, from its type to the end (for example ssh-ed25519 or ssh-rsa)")
			}
		}
		return Key{}, errors.New("this is not a public key. A public key begins with its type, for example ssh-ed25519, ssh-rsa or ecdsa-sha2-nistp256")
	}
	k := Key{Type: f[0]}
	curve, known := kinds[k.Type]
	switch {
	case strings.Contains(k.Type, "-cert-v01@"):
		return Key{}, errors.New("this is an SSH certificate. Give the public key")
	case k.Type == "ssh-dss":
		return Key{}, errors.New("DSA keys are too weak. Give one of these types of key: " + Kinds)
	case !known:
		return Key{}, fmt.Errorf("keys of the type %s are not taken. Give one of these types of key: %s", Comment(k.Type), Kinds)
	case len(f) < 2:
		return Key{}, errors.New("the key is missing after its type")
	}
	var err error
	if k.Blob, err = base64.StdEncoding.Strict().DecodeString(f[1]); err != nil {
		return Key{}, errors.New("the key is not whole. Copy the line again, from its first character to its last character")
	}
	if k.What, err = check(k.Type, curve, k.Blob); err != nil {
		return Key{}, err
	}
	k.Comment = Comment(strings.Join(f[2:], " "))
	return k, nil
}

// check looks into the key: it must be of the type the line says, whole,
// and strong enough.
func check(typ, curve string, blob []byte) (string, error) {
	broken := errors.New("the key is not whole, or it is not of the type that it shows. Copy the line again, from its first character to its last character")
	rest := blob
	next := func() []byte {
		if len(rest) < 4 {
			rest = nil
			return nil
		}
		n := binary.BigEndian.Uint32(rest)
		if uint64(n) > uint64(len(rest)-4) {
			rest = nil
			return nil
		}
		v := rest[4 : 4+n]
		rest = rest[4+n:]
		return v
	}
	if string(next()) != typ {
		return "", broken
	}
	what := ""
	switch {
	case typ == "ssh-rsa":
		eb, nb := next(), next()
		e, n := new(big.Int).SetBytes(eb), new(big.Int).SetBytes(nb)
		if len(eb) == 0 || len(nb) == 0 || eb[0]&0x80 != 0 || nb[0]&0x80 != 0 || e.BitLen() > 64 || e.Cmp(big.NewInt(3)) < 0 || e.Bit(0) == 0 || n.Bit(0) == 0 {
			return "", broken
		}
		if n.BitLen() < MinRSA {
			return "", fmt.Errorf("an RSA key of %d bits is too weak. Use at least %d bits, or, better, an Ed25519 key (ssh-keygen -t ed25519)", n.BitLen(), MinRSA)
		}
		if n.BitLen() > maxRSA {
			return "", fmt.Errorf("an RSA key of %d bits is longer than SSH accepts", n.BitLen())
		}
		what = fmt.Sprintf("RSA, %d bits", n.BitLen())
	case curve != "":
		named, point := string(next()), next()
		c := map[string]ecdh.Curve{"nistp256": ecdh.P256(), "nistp384": ecdh.P384(), "nistp521": ecdh.P521()}[curve]
		if named != curve {
			return "", broken
		}
		if _, err := c.NewPublicKey(point); err != nil {
			return "", broken
		}
		what = "ECDSA P-" + strings.TrimPrefix(curve, "nistp")
	default:
		if len(next()) != 32 {
			return "", broken
		}
		what = "Ed25519"
	}
	if strings.HasPrefix(typ, "sk-") {
		if app := next(); len(app) == 0 || bytes.ContainsFunc(app, unicode.IsControl) {
			return "", broken
		}
		what += ", on a security key"
	}
	if rest == nil || len(rest) != 0 {
		return "", broken
	}
	return what, nil
}

// Skipped is a line of an authorized_keys file that was not taken.
type Skipped struct {
	Line int
	Why  string
}

// ParseFile reads an authorized_keys file: the keys in it that can be
// taken as they are, each once, and the lines that cannot, with the reason.
// A line with options is not taken: its key may have been allowed a part
// of what a login is only.
func ParseFile(data []byte) (keys []Key, skipped []Skipped) {
	seen := map[string]bool{}
	for i, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		k, err := Parse(l)
		switch {
		case err != nil:
			skipped = append(skipped, Skipped{Line: i + 1, Why: err.Error()})
		case !seen[k.Text()]:
			seen[k.Text()] = true
			keys = append(keys, k)
		}
	}
	return keys, skipped
}
