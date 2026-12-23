// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package tacacsauth

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

const key = "lab-tacacs-key"

// request is what the test server read of one packet.
type request struct {
	version, kind, seq, flags byte
	user, port, remAddr, data string
	args                      []string
	acctFlags                 byte
}

// server is a TACACS+ server for the tests: it reveals each request with
// the key, checks its form, and answers as answer says.
type server struct {
	t      *testing.T
	ln     net.Listener
	key    string
	answer func(r request) (body []byte, flags byte)
	mu     sync.Mutex
	got    []request
}

func newServer(t *testing.T, answer func(request) ([]byte, byte)) *server {
	return newServerKey(t, key, answer)
}

func newServerKey(t *testing.T, k string, answer func(request) ([]byte, byte)) *server {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, ln: ln, key: k, answer: answer}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

func (s *server) addr() string { return s.ln.Addr().String() }

func (s *server) requests() []request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]request(nil), s.got...)
}

func (s *server) serve(c net.Conn) {
	defer c.Close()
	// A request hidden with another key reads as noise: the connection is
	// closed, as a real server would.
	defer func() { _ = recover() }()
	strict := s.key == key
	var h [headerLen]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return
	}
	body := make([]byte, binary.BigEndian.Uint32(h[8:12]))
	if _, err := io.ReadFull(c, body); err != nil {
		return
	}
	hide(body, h[4:8], []byte(s.key), h[0], h[2])
	r := request{version: h[0], kind: h[1], seq: h[2], flags: h[3]}
	switch r.kind {
	case typeAuthen:
		if len(body) < 8 {
			if strict {
				s.t.Errorf("authentication START too short")
			}
			return
		}
		l := body[4:8]
		p := 8
		take := func(n byte) string { v := string(body[p : p+int(n)]); p += int(n); return v }
		r.user, r.port, r.remAddr, r.data = take(l[0]), take(l[1]), take(l[2]), take(l[3])
		if strict && (p != len(body) || body[0] != authenLogin || body[2] != authenTypePAP) {
			s.t.Errorf("authentication START not well formed: % x", body)
		}
	case typeAuthor, typeAcct:
		off := 0
		if r.kind == typeAcct {
			r.acctFlags, off = body[0], 1
		}
		l := body[off+4 : off+8]
		count := int(l[3])
		lens := body[off+8 : off+8+count]
		p := off + 8 + count
		take := func(n byte) string { v := string(body[p : p+int(n)]); p += int(n); return v }
		r.user, r.port, r.remAddr = take(l[0]), take(l[1]), take(l[2])
		for _, n := range lens {
			r.args = append(r.args, take(n))
		}
		if strict && p != len(body) {
			s.t.Errorf("request not well formed: % x", body)
		}
	}
	s.mu.Lock()
	s.got = append(s.got, r)
	s.mu.Unlock()
	reply, flags := s.answer(r)
	out := make([]byte, headerLen, headerLen+len(reply))
	out[0], out[1], out[2], out[3] = h[0], h[1], 2, flags
	copy(out[4:8], h[4:8])
	binary.BigEndian.PutUint32(out[8:12], uint32(len(reply)))
	out = append(out, reply...)
	if flags&flagUnencrypted == 0 {
		hide(out[headerLen:], h[4:8], []byte(s.key), h[0], 2)
	}
	_, _ = c.Write(out)
}

func authenReply(status byte, msg string) []byte {
	b := []byte{status, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(msg)))
	return append(b, msg...)
}

func authorReply(status byte, args ...string) []byte {
	b := []byte{status, byte(len(args)), 0, 0, 0, 0}
	for _, a := range args {
		b = append(b, byte(len(a)))
	}
	for _, a := range args {
		b = append(b, a...)
	}
	return b
}

func acctReply(status byte) []byte { return []byte{0, 0, 0, 0, status} }

// A lab-like server: tina's password, and attributes for shell.
func lab(r request) ([]byte, byte) {
	switch r.kind {
	case typeAuthen:
		if r.user == "tina" && r.data == "right" {
			return authenReply(authenPass, ""), 0
		}
		if r.user == "otp" {
			return authenReply(authenGetPass, "Enter your token code"), 0
		}
		return authenReply(authenFail, "no such user\x07"), 0
	case typeAuthor:
		if r.user == "tina" && len(r.args) == 1 && r.args[0] == "service=shell" {
			return authorReply(authorPassAdd, "priv-lvl=15", "roswell-group*vpn-admins"), 0
		}
		return authorReply(authorFail), 0
	default:
		return acctReply(acctSuccess), 0
	}
}

func settings(servers ...string) Settings {
	return Settings{Servers: servers, Secret: key, Service: "shell", Port: "web", Timeout: 2 * time.Second}
}

func TestPasswordAndRole(t *testing.T) {
	srv := newServer(t, lab)
	res, why, err := Check(settings(srv.addr()), "tina", "right", "192.0.2.7")
	if err != nil {
		t.Fatalf("%v (%s)", err, why)
	}
	if !res.Authorized || res.Server != srv.addr() {
		t.Fatalf("result %+v", res)
	}
	if v := res.Values("priv-lvl"); len(v) != 1 || v[0] != "15" {
		t.Errorf("priv-lvl: %q", v)
	}
	// An optional attribute is read as a mandatory one.
	if v := res.Values("Roswell-Group"); len(v) != 1 || v[0] != "vpn-admins" {
		t.Errorf("roswell-group: %q", v)
	}
	// What the server saw: PAP in minor version 1, then authorization in
	// the default version, each the first packet of a session, hidden.
	if len(srv.requests()) != 2 {
		t.Fatalf("%d requests", len(srv.requests()))
	}
	got := srv.requests()
	a, z := got[0], got[1]
	if a.version != 0xc1 || a.seq != 1 || a.flags != 0 || a.user != "tina" || a.data != "right" || a.port != "web" || a.remAddr != "192.0.2.7" {
		t.Errorf("authentication: %+v", a)
	}
	if z.version != 0xc0 || z.seq != 1 || z.kind != typeAuthor || z.user != "tina" || len(z.args) != 1 || z.args[0] != "service=shell" {
		t.Errorf("authorization: %+v", z)
	}
}

func TestRefused(t *testing.T) {
	srv := newServer(t, lab)
	_, why, err := Check(settings(srv.addr()), "tina", "wrong", "")
	if !errors.Is(err, ErrCredentials) || !strings.Contains(why, "rejected") {
		t.Errorf("wrong password: %v, %q", err, why)
	}
	if strings.ContainsAny(why, "\x07") {
		t.Errorf("the server's text is not kept to one line: %q", why)
	}
	// A server that asks for more (a token code of its own).
	if _, why, err = Check(settings(srv.addr()), "otp", "x", ""); !errors.Is(err, ErrCredentials) || !strings.Contains(why, "second step") {
		t.Errorf("a second step: %v, %q", err, why)
	}
}

// A password accepted for a name the service is not allowed to: no
// attribute, so no role, but not an error.
func TestNotAuthorized(t *testing.T) {
	srv := newServer(t, func(r request) ([]byte, byte) {
		if r.kind == typeAuthen {
			return authenReply(authenPass, ""), 0
		}
		return authorReply(authorFail), 0
	})
	res, why, err := Check(settings(srv.addr()), "ted", "pw", "")
	if err != nil || res.Authorized || len(res.Attributes) != 0 || !strings.Contains(why, "does not allow") {
		t.Errorf("%+v, %q, %v", res, why, err)
	}
}

// A server with another key gives answers that cannot be read: it is as if
// it could not be asked, never a refusal or an acceptance.
func TestAnotherKey(t *testing.T) {
	srv := newServerKey(t, "another-key-entirely", lab)
	_, _, err := Check(settings(srv.addr()), "tina", "right", "")
	var un *Unreachable
	if !errors.As(err, &un) {
		t.Errorf("another key: %v", err)
	}
}

// An answer that is not hidden is thrown away (RFC 8907 §4.5).
func TestUnhiddenAnswerRefused(t *testing.T) {
	srv := newServer(t, func(r request) ([]byte, byte) { return authenReply(authenPass, ""), flagUnencrypted })
	_, _, err := Check(settings(srv.addr()), "tina", "right", "")
	var un *Unreachable
	if !errors.As(err, &un) || !strings.Contains(un.Detail, "not encrypted with the shared key") {
		t.Errorf("an answer in the clear: %v", err)
	}
}

// The next server is asked when one does not answer; an answer, even a
// refusal, ends the search.
func TestServersInOrder(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := dead.Addr().String()
	dead.Close()
	srv := newServer(t, lab)
	res, _, err := Check(settings(gone, srv.addr()), "tina", "right", "")
	if err != nil || res.Server != srv.addr() {
		t.Errorf("second server: %+v, %v", res, err)
	}
	_, _, err = Check(settings(gone), "tina", "right", "")
	var un *Unreachable
	if !errors.As(err, &un) || !strings.Contains(un.Detail, gone) {
		t.Errorf("no server: %v", err)
	}
}

func TestAccounting(t *testing.T) {
	srv := newServer(t, lab)
	at, err := Send(settings(srv.addr()), Record{Start: true, User: "tina", RemAddr: "192.0.2.7", Args: []string{"task_id=1", "start_time=1700000000", "service=shell"}})
	if err != nil || at != srv.addr() {
		t.Fatalf("start: %q, %v", at, err)
	}
	if _, err := Send(settings(srv.addr()), Record{User: "tina", Args: []string{"task_id=2", "service=shell", "cmd=commit"}}); err != nil {
		t.Fatal(err)
	}
	if len(srv.requests()) != 2 {
		t.Fatalf("%d records", len(srv.requests()))
	}
	got := srv.requests()
	s, e := got[0], got[1]
	if s.kind != typeAcct || s.version != 0xc0 || s.acctFlags != acctStart || s.user != "tina" || s.remAddr != "192.0.2.7" || len(s.args) != 3 || s.args[0] != "task_id=1" {
		t.Errorf("start record: %+v", s)
	}
	if e.acctFlags != acctStop || e.args[2] != "cmd=commit" {
		t.Errorf("stop record: %+v", e)
	}
	// A server that does not take it: the error says so.
	refuse := newServer(t, func(request) ([]byte, byte) { return acctReply(acctError), 0 })
	if _, err := Send(settings(refuse.addr()), Record{User: "tina"}); err == nil || !strings.Contains(err.Error(), "did not accept the record") {
		t.Errorf("refused record: %v", err)
	}
}

// What the protocol cannot carry is refused before anything is sent.
func TestLimits(t *testing.T) {
	if _, _, err := Check(settings("127.0.0.1:1"), "tina", strings.Repeat("x", 256), ""); !errors.Is(err, ErrCredentials) {
		t.Errorf("a long password: %v", err)
	}
	if _, _, err := Check(settings("127.0.0.1:1"), "tina", "", ""); !errors.Is(err, ErrCredentials) {
		t.Errorf("no password: %v", err)
	}
}

// The pad of RFC 8907 §4.5 hides and reveals, over more than one MD5
// block, and depends on every input.
func TestHide(t *testing.T) {
	body := []byte(strings.Repeat("abcdefghij", 5))
	orig := string(body)
	id := []byte{1, 2, 3, 4}
	hide(body, id, []byte(key), 0xc1, 1)
	if string(body) == orig {
		t.Fatal("nothing hidden")
	}
	other := []byte(orig)
	hide(other, id, []byte(key), 0xc1, 3)
	if string(other) == string(body) {
		t.Error("the pad does not depend on the sequence number")
	}
	hide(body, id, []byte(key), 0xc1, 1)
	if string(body) != orig {
		t.Error("revealing does not give the body back")
	}
}
