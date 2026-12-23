// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package tacacsauth asks a TACACS+ server whether a name and a password
// are an admin's, and what the admin may be (RFC 8907, D299): an
// authentication START of type PAP, then an authorization REQUEST for one
// service, whose reply carries the attributes that give the role. It also
// sends the accounting records of what admins do.
//
// The body of every packet is hidden with the shared key (RFC 8907 §4.5),
// through MD5; an answer that is not hidden is thrown away. Hiding is not
// integrity: someone on the path who knows what a packet says can change
// it without the key (RFC 8907 §10). TACACS+ is for a network that only
// the gateway and the servers are on, and the gateway's own second factor
// stays on unless the server asks one itself. Not available in FIPS mode.
package tacacsauth

import (
	"bytes"
	"crypto/md5" // #nosec: RFC 8907 §4.5 defines nothing else
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Settings say where the servers are and what is shared with them.
type Settings struct {
	Servers []string // host:port
	Secret  string
	// Service is what authorization is asked for (service=...).
	Service string
	// Port names where the admin logs in on this gateway (the port field).
	Port string
	// Timeout is for one server: connecting, asking, and the answer.
	Timeout time.Duration
}

// Result is what the server said about an admin.
type Result struct {
	Server string
	// Attributes are those of the authorization reply, as name=value
	// (an optional one, name*value, is written the same way).
	Attributes []string
	// Authorized: the server allowed the service. When it did not, the
	// password was still accepted and Attributes is empty.
	Authorized bool
}

// Values returns the values of one attribute of the authorization reply.
func (r Result) Values(attribute string) []string {
	var out []string
	for _, a := range r.Attributes {
		if n, v, ok := strings.Cut(a, "="); ok && strings.EqualFold(n, attribute) {
			out = append(out, v)
		}
	}
	return out
}

// ErrCredentials: a server answered, and the name and password are not an
// admin's.
var ErrCredentials = errors.New("the TACACS+ server does not accept this name with this password")

// Unreachable is a server that could not be asked, or whose answer cannot
// be read.
type Unreachable struct{ Detail string }

func (u *Unreachable) Error() string { return u.Detail }

// The protocol's numbers (RFC 8907).
const (
	majorVersion = 0xc0
	minorDefault = 0x00
	minorOne     = 0x01

	typeAuthen = 0x01
	typeAuthor = 0x02
	typeAcct   = 0x03

	flagUnencrypted = 0x01

	authenLogin        = 0x01 // action
	authenTypePAP      = 0x02
	authenServiceLogin = 0x01
	privLvlUser        = 0x01
	authenMethodTACACS = 0x06

	authenPass    = 0x01
	authenFail    = 0x02
	authenGetData = 0x03
	authenGetUser = 0x04
	authenGetPass = 0x05
	authenRestart = 0x06
	authenError   = 0x07
	authenFollow  = 0x21

	authorPassAdd  = 0x01
	authorPassRepl = 0x02
	authorFail     = 0x10
	authorError    = 0x11
	authorFollow   = 0x21

	acctStart   = 0x02
	acctStop    = 0x04
	acctSuccess = 0x01
	acctError   = 0x02
	acctFollow  = 0x21

	headerLen = 12
	// maxBody bounds what is read of an answer.
	maxBody = 64 << 10
	// maxField is what one length byte can say.
	maxField = 255
	// MaxPassword is the longest password the protocol carries.
	MaxPassword = maxField
)

// Check asks the servers in order: the first that answers is the one. The
// second result says in words why a name was not accepted, for the log;
// remAddr is where the admin logs in from.
func Check(s Settings, name, password, remAddr string) (Result, string, error) {
	if password == "" || len(password) > maxField || name == "" || len(name) > maxField {
		return Result{}, "the protocol cannot send this name or this password", ErrCredentials
	}
	if len(remAddr) > maxField {
		remAddr = ""
	}
	if s.Timeout <= 0 {
		s.Timeout = 5 * time.Second
	}
	var last string
	for _, srv := range s.Servers {
		res, why, err := ask(s, srv, name, password, remAddr)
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

func ask(s Settings, server, name, password, remAddr string) (Result, string, error) {
	// Authentication: one session.
	body := []byte{authenLogin, privLvlUser, authenTypePAP, authenServiceLogin}
	body, err := withFields(body, name, s.Port, remAddr, password)
	if err != nil {
		return Result{}, "", &Unreachable{err.Error()}
	}
	reply, err := exchange(s, server, majorVersion|minorOne, typeAuthen, body)
	if err != nil {
		return Result{}, "", err
	}
	if len(reply) < 6 {
		return Result{}, "", &Unreachable{"an authentication reply is too short"}
	}
	msgLen, dataLen := int(binary.BigEndian.Uint16(reply[2:4])), int(binary.BigEndian.Uint16(reply[4:6]))
	if 6+msgLen+dataLen != len(reply) {
		return Result{}, "", &Unreachable{"the lengths in an authentication reply are not correct. The shared key is different, or the reply is not from the server"}
	}
	msg := printable(reply[6 : 6+msgLen])
	switch reply[0] {
	case authenPass:
	case authenFail:
		return Result{}, said("the server rejected the name or the password", msg), ErrCredentials
	case authenGetData, authenGetUser, authenGetPass:
		return Result{}, said("the server asks for more than the password (a second step of its own). The gateway does not support this step", msg), ErrCredentials
	case authenRestart:
		return Result{}, said("the server asks for a type of login that is not PAP", msg), ErrCredentials
	case authenError:
		return Result{}, "", &Unreachable{said("the server reports an error", msg)}
	case authenFollow:
		return Result{}, "", &Unreachable{"the server sends the gateway to a different server. The gateway does not go to that server. Configure that server here"}
	default:
		return Result{}, "", &Unreachable{fmt.Sprintf("an authentication reply of an unknown type (%d)", reply[0])}
	}
	// Authorization: a session of its own.
	args := []string{"service=" + s.Service}
	body = []byte{authenMethodTACACS, privLvlUser, authenTypePAP, authenServiceLogin}
	body, err = withArgs(body, name, s.Port, remAddr, args)
	if err != nil {
		return Result{}, "", &Unreachable{err.Error()}
	}
	reply, err = exchange(s, server, majorVersion|minorDefault, typeAuthor, body)
	if err != nil {
		return Result{}, "", err
	}
	if len(reply) < 6 {
		return Result{}, "", &Unreachable{"an authorization reply is too short"}
	}
	count := int(reply[1])
	msgLen, dataLen = int(binary.BigEndian.Uint16(reply[2:4])), int(binary.BigEndian.Uint16(reply[4:6]))
	at := 6 + count
	if at > len(reply) {
		return Result{}, "", &Unreachable{"an authorization reply is too short"}
	}
	total := at + msgLen + dataLen
	for _, l := range reply[6:at] {
		total += int(l)
	}
	if total != len(reply) {
		return Result{}, "", &Unreachable{"the lengths in an authorization reply are not correct. The shared key is different, or the reply is not from the server"}
	}
	msg = printable(reply[at : at+msgLen])
	res := Result{}
	switch reply[0] {
	case authorPassAdd, authorPassRepl:
		res.Authorized = true
		p := at + msgLen + dataLen
		for _, l := range reply[6:at] {
			a := string(reply[p : p+int(l)])
			p += int(l)
			// A mandatory attribute is name=value, an optional one
			// name*value: both say the same here.
			if i := strings.IndexAny(a, "=*"); i > 0 {
				a = a[:i] + "=" + a[i+1:]
			}
			res.Attributes = append(res.Attributes, printable([]byte(a)))
		}
	case authorFail:
		return res, said("the password was accepted, but the server does not allow the service "+s.Service, msg), nil
	case authorError:
		return Result{}, "", &Unreachable{said("the server reports an error in authorization", msg)}
	case authorFollow:
		return Result{}, "", &Unreachable{"the server sends the gateway to a different server. The gateway does not go to that server. Configure that server here"}
	default:
		return Result{}, "", &Unreachable{fmt.Sprintf("an authorization reply of an unknown type (%d)", reply[0])}
	}
	return res, "", nil
}

// Record is one accounting record (RFC 8907 §7): Start says that a
// session began, otherwise one ended or a command was done. Args are
// name=value (task_id, start_time, cmd, ...).
type Record struct {
	Start   bool
	User    string
	RemAddr string
	Args    []string
}

// Send gives a record to the first server that takes it.
func Send(s Settings, r Record) (string, error) {
	if s.Timeout <= 0 {
		s.Timeout = 5 * time.Second
	}
	flags := byte(acctStop)
	if r.Start {
		flags = acctStart
	}
	body := []byte{flags, authenMethodTACACS, privLvlUser, authenTypePAP, authenServiceLogin}
	body, err := withArgs(body, r.User, s.Port, r.RemAddr, r.Args)
	if err != nil {
		return "", err
	}
	var last string
	for _, srv := range s.Servers {
		reply, err := exchange(s, srv, majorVersion|minorDefault, typeAcct, body)
		if err != nil {
			last = srv + ": " + err.Error()
			continue
		}
		if len(reply) < 5 {
			last = srv + ": an accounting reply is too short"
			continue
		}
		msgLen, dataLen := int(binary.BigEndian.Uint16(reply[0:2])), int(binary.BigEndian.Uint16(reply[2:4]))
		if 5+msgLen+dataLen != len(reply) {
			last = srv + ": the lengths in an accounting reply are not correct"
			continue
		}
		switch reply[4] {
		case acctSuccess:
			return srv, nil
		case acctError:
			last = srv + ": " + said("the server did not accept the record", printable(reply[5:5+msgLen]))
		case acctFollow:
			last = srv + ": the server sends the gateway to a different server. The gateway does not go to that server"
		default:
			last = fmt.Sprintf("%s: an accounting reply of an unknown type (%d)", srv, reply[4])
		}
	}
	if last == "" {
		last = "no server is configured"
	}
	return "", errors.New(last)
}

// withFields appends the lengths, then the fields, of an authentication
// START: user, port, rem_addr, data.
func withFields(body []byte, fields ...string) ([]byte, error) {
	for _, f := range fields {
		if len(f) > maxField {
			return nil, errors.New("a field is longer than the protocol can send")
		}
		body = append(body, byte(len(f)))
	}
	for _, f := range fields {
		body = append(body, f...)
	}
	return body, nil
}

// withArgs appends user, port and rem_addr with the arguments, as an
// authorization or accounting REQUEST has them.
func withArgs(body []byte, user, port, remAddr string, args []string) ([]byte, error) {
	if len(args) > maxField {
		return nil, errors.New("too many arguments")
	}
	for _, f := range []string{user, port, remAddr} {
		if len(f) > maxField {
			return nil, errors.New("a field is longer than the protocol can send")
		}
		body = append(body, byte(len(f)))
	}
	body = append(body, byte(len(args)))
	for _, a := range args {
		if len(a) > maxField {
			return nil, errors.New("an argument is longer than the protocol can send")
		}
		body = append(body, byte(len(a)))
	}
	for _, f := range []string{user, port, remAddr} {
		body = append(body, f...)
	}
	for _, a := range args {
		body = append(body, a...)
	}
	return body, nil
}

// exchange sends one packet as the first of a new session, on a
// connection of its own, and returns the body of the answer, revealed.
func exchange(s Settings, server string, version, kind byte, body []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", server, s.Timeout)
	if err != nil {
		return nil, &Unreachable{err.Error()}
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.Timeout))
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, &Unreachable{err.Error()}
	}
	key := []byte(s.Secret)
	pkt := make([]byte, headerLen, headerLen+len(body))
	pkt[0], pkt[1], pkt[2], pkt[3] = version, kind, 1, 0
	copy(pkt[4:8], id[:])
	binary.BigEndian.PutUint32(pkt[8:12], uint32(len(body)))
	pkt = append(pkt, body...)
	hide(pkt[headerLen:], id[:], key, version, 1)
	if _, err := conn.Write(pkt); err != nil {
		return nil, &Unreachable{err.Error()}
	}
	var h [headerLen]byte
	if _, err := io.ReadFull(conn, h[:]); err != nil {
		return nil, &Unreachable{"no answer (" + err.Error() + "). Make sure that the address and the shared key are correct, and that the server knows this gateway as a client"}
	}
	switch {
	case h[0]&0xf0 != majorVersion:
		return nil, &Unreachable{"the answer is not TACACS+"}
	case h[1] != kind:
		return nil, &Unreachable{"the answer is of a different type than the request"}
	case h[2] != 2:
		return nil, &Unreachable{"the answer is not the second packet of the session"}
	case !bytes.Equal(h[4:8], id[:]):
		return nil, &Unreachable{"the answer is for another session"}
	case h[3]&flagUnencrypted != 0:
		return nil, &Unreachable{"the answer is not encrypted with the shared key. Give the server the key for this gateway"}
	}
	n := binary.BigEndian.Uint32(h[8:12])
	if n > maxBody {
		return nil, &Unreachable{"the answer is too large"}
	}
	reply := make([]byte, n)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return nil, &Unreachable{"the answer is not complete: " + err.Error()}
	}
	hide(reply, h[4:8], key, h[0], h[2])
	return reply, nil
}

// hide is the obfuscation of RFC 8907 §4.5, which reveals as well: the
// body XOR a pad of MD5{session_id, key, version, seq_no[, previous]}.
func hide(body, session, key []byte, version, seq byte) {
	var prev []byte
	for i := 0; i < len(body); i += md5.Size {
		h := md5.New()
		h.Write(session)
		h.Write(key)
		h.Write([]byte{version, seq})
		h.Write(prev)
		prev = h.Sum(nil)
		for j := 0; j < md5.Size && i+j < len(body); j++ {
			body[i+j] ^= prev[j]
		}
	}
}

// printable keeps a server's text to what a log line can hold.
func printable(b []byte) string {
	out := make([]rune, 0, len(b))
	for _, r := range string(b) {
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		out = append(out, r)
	}
	return strings.TrimSpace(string(out))
}

func said(what, msg string) string {
	if msg == "" {
		return what
	}
	return what + ": " + msg
}
