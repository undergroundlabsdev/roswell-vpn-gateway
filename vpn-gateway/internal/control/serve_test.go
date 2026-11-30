// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package control

import (
	"net"
	"path/filepath"
	"testing"
	"time"
)

// A request that waits must not hold another up on a socket served with
// ServeEach: a bundle import waits for the web service, which asks on the
// same socket (D240). With Serve the second one waits its turn.
func TestServeEachAnswersWhileAnotherWaits(t *testing.T) {
	for _, each := range []bool{true, false} {
		sock := filepath.Join(t.TempDir(), "s")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		handle := func(r Request) Response {
			if r.Op == "wait" {
				<-release
			}
			return Response{OK: true, Text: r.Op}
		}
		allowed := func(net.Conn) error { return nil }
		if each {
			go ServeEach(l, allowed, handle)
		} else {
			go Serve(l, allowed, handle)
		}
		waiting := make(chan *Response, 1)
		go func() {
			r, _ := Call(sock, Request{Op: "wait"}, 10*time.Second)
			waiting <- r
		}()
		time.Sleep(100 * time.Millisecond)
		quick := make(chan *Response, 1)
		go func() {
			r, _ := Call(sock, Request{Op: "quick"}, 10*time.Second)
			quick <- r
		}()
		select {
		case r := <-quick:
			if !each || r == nil || r.Text != "quick" {
				t.Errorf("each=%v: the second request was answered while the first waited: %+v", each, r)
			}
		case <-time.After(500 * time.Millisecond):
			if each {
				t.Error("ServeEach held the second request up")
			}
		}
		close(release)
		if r := <-waiting; r == nil || r.Text != "wait" {
			t.Errorf("each=%v: the first request: %+v", each, r)
		}
		if !each {
			<-quick
		}
		l.Close()
	}
}

// Whether the caller is root is the kernel's word, never the request's
// (D293).
func TestRootIsTheKernelsWord(t *testing.T) {
	for _, uid := range []uint32{0, 991} {
		sock := filepath.Join(t.TempDir(), "s")
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan bool, 2)
		go ServeEachAs(l, func(net.Conn) error { return nil }, func(net.Conn) (uint32, error) { return uid, nil },
			func(r Request) Response { got <- r.Root; return Response{OK: true} })
		if _, err := Call(sock, Request{Op: "x", Root: true}, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		if root := <-got; root != (uid == 0) {
			t.Errorf("uid %d: Root = %v", uid, root)
		}
		// Said in the request itself: not understood, and not root.
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = c.Write([]byte(`{"op":"x","Root":true}` + "\n"))
		buf := make([]byte, 512)
		n, _ := c.Read(buf)
		c.Close()
		if uid != 0 {
			select {
			case root := <-got:
				if root {
					t.Error("a request made itself root")
				}
			default:
				_ = n // refused before the handler: also right
			}
		}
		l.Close()
	}
}
