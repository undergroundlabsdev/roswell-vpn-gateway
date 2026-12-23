// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package cluster

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"time"
)

// A code of a second factor is good for one login (D363). Both members hold
// the same second factors, so the member where a code was used tells the
// other at once, in a small message of its own: the accounts do not change
// by a login, and do not travel for it.

// UsedCode says that the codes of an account up to a time step are used; or,
// with As, that the directory let its admin in by that name then (D364).
type UsedCode struct {
	Name string `json:"name"`
	As   string `json:"as,omitempty"`
	Step int64  `json:"step"`
}

// MaxUsedCodes bounds one such message; what is left goes with the next.
const MaxUsedCodes = 1000

// SendUsedCodes is a short visit that tells the other member: hello both
// ways, the message, its answer. A member of a release before 1.12 does not
// know it and is sent none; that is no error.
func SendUsedCodes(addrs []string, own tls.Certificate, ca *x509.Certificate, peerUUID string, root Root, used []UsedCode) error {
	me, err := root.Info()
	if err != nil {
		return err
	}
	cfg := clientConfig(own, ca, peerUUID)
	last := errors.New("the address of the other member is not known")
	for _, a := range Order(addrs) {
		answered, err := usedCodesOver(netip.AddrPortFrom(a, Port).String(), cfg, me, used)
		if err == nil || answered {
			return err
		}
		last = err
	}
	return last
}

func usedCodesOver(target string, cfg *tls.Config, me Info, used []UsedCode) (answered bool, err error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	raw, err := d.Dial("tcp", target)
	if err != nil {
		return false, err
	}
	defer raw.Close()
	c := tls.Client(raw, cfg)
	l := newLink(c)
	if err := c.Handshake(); err != nil {
		return false, err
	}
	if err := l.send(message{Kind: kindHello, Channel: Channel, Info: &me}); err != nil {
		return false, err
	}
	hello, err := l.read(kindHello)
	if err != nil {
		return hello.Kind == kindRefused, err
	}
	if hello.Info == nil {
		return true, errors.New("the other member did not send data about itself")
	}
	if err := compatible(hello.Channel, me, *hello.Info); err != nil {
		return true, err
	}
	if hello.Info.UsedCodes {
		if err := l.send(message{Kind: kindUsedCodes, UsedCodes: used}); err != nil {
			return true, err
		}
		if _, err := l.read(kindDone); err != nil {
			return true, err
		}
	}
	return true, l.send(message{Kind: kindDone})
}
