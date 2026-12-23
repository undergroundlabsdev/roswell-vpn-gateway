// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package radiusauth asks a RADIUS server whether a name and a password
// are an admin's (SPEC §9, D281): one Access-Request with the password as
// PAP (RFC 2865), and the Access-Accept's attributes say what the admin
// is.
//
// Every request carries a Message-Authenticator (RFC 3579), first among
// its attributes, and an answer without a valid one is thrown away: that
// is what keeps an attacker on the path from turning a reject into an
// accept. The protocol's own protections are MD5, which is why classic
// RADIUS is not available in FIPS mode.
package radiusauth

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" // #nosec: RFC 2865 and RFC 3579 define nothing else
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Settings say where the servers are and what is shared with them.
type Settings struct {
	Servers []string // host:port
	Secret  string
	// NASIdentifier names this gateway to the server.
	NASIdentifier string
	// Timeout is for one try with one server; each gets Tries of them.
	Timeout time.Duration
	Tries   int
}

// Result is what the server said about an admin.
type Result struct {
	Server   string
	FilterID []string // the Filter-Id attributes of the Access-Accept
	Class    []string // its Class attributes
}

// ErrCredentials: a server answered, and the name and password are not an
// admin's.
var ErrCredentials = errors.New("the RADIUS server does not accept this name with this password")

// Unreachable is a server that could not be asked, or whose answer cannot
// be trusted.
type Unreachable struct{ Detail string }

func (u *Unreachable) Error() string { return u.Detail }

const (
	accessRequest   = 1
	accessAccept    = 2
	accessReject    = 3
	accessChallenge = 11

	attrUserName     = 1
	attrUserPassword = 2
	attrFilterID     = 11
	attrClass        = 25
	attrNASID        = 32
	attrMessageAuth  = 80

	maxPacket = 4096
	// MaxPassword is the longest password the protocol carries.
	MaxPassword = 128
)

// Check asks the servers in order. The second result says in words why a
// name was not accepted, for the log.
func Check(s Settings, name, password string) (Result, string, error) {
	if password == "" || len(password) > MaxPassword || name == "" || len(name) > 253 {
		return Result{}, "the protocol cannot send this name or this password", ErrCredentials
	}
	if s.Timeout <= 0 {
		s.Timeout = 4 * time.Second
	}
	if s.Tries <= 0 {
		s.Tries = 2
	}
	var last string
	for _, srv := range s.Servers {
		res, why, err := ask(s, srv, name, password)
		res.Server = srv
		var un *Unreachable
		if errors.As(err, &un) {
			last = srv + ": " + un.Detail
			continue
		}
		return res, why, err
	}
	if last == "" {
		last = "no server is configured"
	}
	return Result{}, "", &Unreachable{last}
}

func ask(s Settings, server, name, password string) (Result, string, error) {
	conn, err := net.DialTimeout("udp", server, s.Timeout)
	if err != nil {
		return Result{}, "", &Unreachable{err.Error()}
	}
	defer conn.Close()
	req, auth, err := request(s, name, password)
	if err != nil {
		return Result{}, "", &Unreachable{err.Error()}
	}
	buf := make([]byte, maxPacket)
	detail := "no answer"
	for try := 0; try < s.Tries; try++ {
		_ = conn.SetDeadline(time.Now().Add(s.Timeout))
		if _, err := conn.Write(req); err != nil {
			detail = err.Error()
			continue
		}
		// An answer that is not this request's, or not from somebody who
		// knows the secret, is as if it had not come.
		for {
			n, err := conn.Read(buf)
			if err != nil {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					detail = err.Error()
				}
				break
			}
			code, attrs, perr := answer(buf[:n], req[1], auth, []byte(s.Secret))
			if perr != nil {
				detail = "an answer was ignored: " + perr.Error()
				continue
			}
			var res Result
			for _, a := range attrs {
				switch a.kind {
				case attrFilterID:
					res.FilterID = append(res.FilterID, string(a.value))
				case attrClass:
					res.Class = append(res.Class, string(a.value))
				}
			}
			switch code {
			case accessAccept:
				return res, "", nil
			case accessReject:
				return res, "the server rejected the name or the password", ErrCredentials
			case accessChallenge:
				return res, "the server answered with a challenge (a second step of its own). The gateway does not support this step", ErrCredentials
			}
			detail = fmt.Sprintf("an answer of an unknown type (%d)", code)
		}
	}
	return Result{}, "", &Unreachable{detail + ". Make sure that the address and the shared secret are correct, and that the server knows this gateway as a client"}
}

type attr struct {
	kind  byte
	value []byte
}

// request builds an Access-Request and returns it with its authenticator.
func request(s Settings, name, password string) ([]byte, []byte, error) {
	auth := make([]byte, 16)
	id := make([]byte, 1)
	if _, err := rand.Read(auth); err != nil {
		return nil, nil, err
	}
	if _, err := rand.Read(id); err != nil {
		return nil, nil, err
	}
	secret := []byte(s.Secret)
	p := []byte{accessRequest, id[0], 0, 0}
	p = append(p, auth...)
	// The Message-Authenticator first, all zero until the rest is there.
	maAt := len(p) + 2
	p = append(p, attrMessageAuth, 18)
	p = append(p, make([]byte, 16)...)
	add := func(kind byte, value []byte) {
		p = append(p, kind, byte(len(value)+2))
		p = append(p, value...)
	}
	add(attrUserName, []byte(name))
	add(attrUserPassword, hide([]byte(password), secret, auth))
	if s.NASIdentifier != "" && len(s.NASIdentifier) <= 253 {
		add(attrNASID, []byte(s.NASIdentifier))
	}
	if len(p) > maxPacket {
		return nil, nil, errors.New("the request is too large")
	}
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	mac := hmac.New(md5.New, secret)
	mac.Write(p)
	copy(p[maAt:maAt+16], mac.Sum(nil))
	return p, auth, nil
}

// hide is the User-Password of RFC 2865 §5.2.
func hide(password, secret, auth []byte) []byte {
	padded := make([]byte, (len(password)+15)/16*16)
	copy(padded, password)
	out := make([]byte, len(padded))
	prev := auth
	for i := 0; i < len(padded); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = padded[i+j] ^ b[j]
		}
		prev = out[i : i+16]
	}
	return out
}

// answer checks a packet as the answer to a request: its identifier, its
// authenticator and its Message-Authenticator, all of which need the
// shared secret to make.
func answer(p []byte, id byte, reqAuth, secret []byte) (byte, []attr, error) {
	if len(p) < 20 {
		return 0, nil, errors.New("the answer is too short")
	}
	length := int(binary.BigEndian.Uint16(p[2:4]))
	if length < 20 || length > len(p) {
		return 0, nil, errors.New("its length is not the length that it shows")
	}
	p = p[:length]
	if p[1] != id {
		return 0, nil, errors.New("it is the answer to a different request")
	}
	h := md5.New()
	h.Write(p[:4])
	h.Write(reqAuth)
	h.Write(p[20:])
	h.Write(secret)
	if !hmac.Equal(h.Sum(nil), p[4:20]) {
		return 0, nil, errors.New("its authenticator is not correct. The shared secret is different, or the answer is not from the server")
	}
	var attrs []attr
	maAt := -1
	for i := 20; i < len(p); {
		if i+2 > len(p) || int(p[i+1]) < 2 || i+int(p[i+1]) > len(p) {
			return 0, nil, errors.New("an attribute does not have the correct format")
		}
		l := int(p[i+1])
		if p[i] == attrMessageAuth {
			if l != 18 || maAt >= 0 {
				return 0, nil, errors.New("its Message-Authenticator does not have the correct format")
			}
			maAt = i + 2
		}
		attrs = append(attrs, attr{p[i], p[i+2 : i+l]})
		i += l
	}
	if maAt < 0 {
		return 0, nil, errors.New("it has no Message-Authenticator. The server must send one (FreeRADIUS: require_message_authenticator. Version 3.2.5 and later send it automatically)")
	}
	// The Message-Authenticator of an answer is over the packet with the
	// request's authenticator in place of its own, and itself as zeros.
	c := bytes.Clone(p)
	copy(c[4:20], reqAuth)
	for i := 0; i < 16; i++ {
		c[maAt+i] = 0
	}
	mac := hmac.New(md5.New, secret)
	mac.Write(c)
	if !hmac.Equal(mac.Sum(nil), p[maAt:maAt+16]) {
		return 0, nil, errors.New("its Message-Authenticator is not correct")
	}
	return p[0], attrs, nil
}
