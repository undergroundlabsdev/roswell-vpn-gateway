// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package radiusauth

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// server is a RADIUS server of a few lines: it knows one admin, and can be
// told to answer wrongly.
type server struct {
	conn   net.PacketConn
	secret string
	// noMA leaves the Message-Authenticator out; forge accepts everybody
	// without knowing the secret; challenge answers with a challenge.
	mu                     sync.Mutex
	noMA, forge, challenge bool
}

func (s *server) set(f func()) { s.mu.Lock(); f(); s.mu.Unlock() }

func start(t *testing.T, secret string) *server {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{conn: c, secret: secret}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, maxPacket)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			s.mu.Lock()
			noMA, forge, challenge := s.noMA, s.forge, s.challenge
			s.mu.Unlock()
			req := append([]byte(nil), buf[:n]...)
			name, hidden := "", []byte(nil)
			hasMA := false
			for i := 20; i < len(req); i += int(req[i+1]) {
				v := req[i+2 : i+int(req[i+1])]
				switch req[i] {
				case attrUserName:
					name = string(v)
				case attrUserPassword:
					hidden = v
				case attrMessageAuth:
					hasMA = true
				}
			}
			// The password is hidden the same way back.
			pw := strings.TrimRight(string(hide2(hidden, []byte(s.secret), req[4:20])), "\x00")
			code := byte(accessReject)
			var attrs []byte
			if hasMA && name == "rita" && pw == "the server's password" {
				code = accessAccept
				attrs = append(attrs, attrFilterID, byte(2+len("vpn-admins")))
				attrs = append(attrs, "vpn-admins"...)
				attrs = append(attrs, attrClass, 5, 'n', 'o', 'c')
			}
			if challenge {
				code = accessChallenge
			}
			secret := []byte(s.secret)
			if forge {
				code, secret = accessAccept, []byte("not the secret")
			}
			out := []byte{code, req[1], 0, 0}
			out = append(out, req[4:20]...)
			maAt := -1
			if !noMA {
				maAt = len(out) + 2
				out = append(out, attrMessageAuth, 18)
				out = append(out, make([]byte, 16)...)
			}
			out = append(out, attrs...)
			binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
			if maAt > 0 {
				mac := hmac.New(md5.New, secret)
				mac.Write(out)
				copy(out[maAt:], mac.Sum(nil))
			}
			h := md5.New()
			h.Write(out)
			h.Write(secret)
			copy(out[4:20], h.Sum(nil))
			_, _ = c.WriteTo(out, from)
		}
	}()
	return s
}

// hide2 undoes hide.
func hide2(hidden, secret, auth []byte) []byte {
	out := make([]byte, len(hidden))
	prev := auth
	for i := 0; i+16 <= len(hidden); i += 16 {
		h := md5.New()
		h.Write(secret)
		h.Write(prev)
		b := h.Sum(nil)
		for j := 0; j < 16; j++ {
			out[i+j] = hidden[i+j] ^ b[j]
		}
		prev = hidden[i : i+16]
	}
	return out
}

func TestAccessRequest(t *testing.T) {
	const secret = "shared-with-the-server"
	s := start(t, secret)
	set := Settings{Servers: []string{s.conn.LocalAddr().String()}, Secret: secret, NASIdentifier: "gw1", Timeout: 300 * time.Millisecond, Tries: 1}

	res, _, err := Check(set, "rita", "the server's password")
	if err != nil || len(res.FilterID) != 1 || res.FilterID[0] != "vpn-admins" || len(res.Class) != 1 || res.Class[0] != "noc" {
		t.Fatalf("%+v %v", res, err)
	}
	for _, c := range [][2]string{{"rita", "wrong"}, {"nobody", "the server's password"}, {"rita", ""}} {
		if _, _, err := Check(set, c[0], c[1]); !errors.Is(err, ErrCredentials) {
			t.Fatalf("%v: %v", c, err)
		}
	}
	// A password longer than one block.
	if _, _, err := Check(set, "rita", strings.Repeat("x", 40)); !errors.Is(err, ErrCredentials) {
		t.Fatal(err)
	}
	// A challenge is not an accept.
	s.set(func() { s.challenge = true })
	if _, why, err := Check(set, "rita", "the server's password"); !errors.Is(err, ErrCredentials) || !strings.Contains(why, "challenge") {
		t.Fatal(why, err)
	}
	s.set(func() { s.challenge = false })

	var un *Unreachable
	// An accept from somebody who does not know the secret is thrown away.
	s.set(func() { s.forge = true })
	if _, _, err := Check(set, "nobody", "x"); !errors.As(err, &un) || !strings.Contains(un.Detail, "authenticator is not correct") {
		t.Fatalf("a forged accept: %v", err)
	}
	s.set(func() { s.forge = false })
	// So is an answer without a Message-Authenticator.
	s.set(func() { s.noMA = true })
	if _, _, err := Check(set, "rita", "the server's password"); !errors.As(err, &un) || !strings.Contains(un.Detail, "no Message-Authenticator") {
		t.Fatalf("an answer without a Message-Authenticator: %v", err)
	}
	s.set(func() { s.noMA = false })
	// Another secret here: nothing the server says is believed.
	wrong := set
	wrong.Secret = "another secret"
	if _, _, err := Check(wrong, "rita", "the server's password"); !errors.As(err, &un) {
		t.Fatalf("%v", err)
	}
	// The first server is gone: the second is asked.
	dead, _ := net.ListenPacket("udp", "127.0.0.1:0")
	gone := dead.LocalAddr().String()
	dead.Close()
	two := set
	two.Servers = []string{gone, set.Servers[0]}
	if res, _, err := Check(two, "rita", "the server's password"); err != nil || res.Server != set.Servers[0] {
		t.Fatalf("%+v %v", res, err)
	}
	two.Servers = []string{gone}
	if _, _, err := Check(two, "rita", "the server's password"); !errors.As(err, &un) {
		t.Fatalf("%v", err)
	}
}

// The example of RFC 2865 §7.1: the hidden password of its Access-Request.
func TestHideIsRFC2865(t *testing.T) {
	auth, _ := hex.DecodeString("0f403f9473978057bd83d5cb98f4227a")
	want, _ := hex.DecodeString("0dbe708d93d413ce3196e43f782a0aee")
	if got := hide([]byte("arctangent"), []byte("xyzzy5461"), auth); hex.EncodeToString(got) != hex.EncodeToString(want) {
		t.Fatalf("%x", got)
	}
}
