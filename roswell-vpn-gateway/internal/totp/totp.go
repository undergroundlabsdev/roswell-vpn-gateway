// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package totp is the time-based one-time password of RFC 6238, the second
// factor of local accounts (SPEC §9). It is the standard construction over
// the standard library's HMAC; no cryptographic primitive is written here.
//
// HMAC-SHA-1, 6 digits and 30-second steps are what authenticator apps
// expect. SHA-1 is used here only inside HMAC.
package totp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

const (
	// Period is the length of one time step.
	Period = 30 * time.Second
	// Digits in a code.
	Digits = 6
	// SecretBytes is the length of a new secret (RFC 4226 recommends 160 bits).
	SecretBytes = 20
	// Skew is how many steps before and after the current one are accepted,
	// for clocks that are a little apart.
	Skew = 1
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSecret returns a new random secret.
func NewSecret() ([]byte, error) {
	s := make([]byte, SecretBytes)
	_, err := rand.Read(s)
	return s, err
}

// Encode writes a secret the way authenticator apps take it.
func Encode(secret []byte) string { return b32.EncodeToString(secret) }

// URI is the otpauth URI that authenticator apps read, also as a QR code.
func URI(issuer, account string, secret []byte) string {
	v := url.Values{}
	v.Set("secret", Encode(secret))
	v.Set("issuer", issuer)
	v.Set("algorithm", "SHA1")
	v.Set("digits", fmt.Sprint(Digits))
	v.Set("period", fmt.Sprint(int(Period/time.Second)))
	return "otpauth://totp/" + url.PathEscape(issuer+":"+account) + "?" + v.Encode()
}

// Step is the time step a moment falls in.
func Step(t time.Time) int64 { return t.Unix() / int64(Period/time.Second) }

// Start is when a time step begins.
func Start(step int64) time.Time { return time.Unix(step*int64(Period/time.Second), 0) }

// Code is the code for one time step.
func Code(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", Digits, n%1000000)
}

// Verify checks a code at a moment. It returns the time step the code
// belongs to, so that the caller can refuse a code that was used before:
// a code is accepted once only, for steps after lastUsed.
func Verify(secret []byte, code string, now time.Time, lastUsed int64) (step int64, ok bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != Digits {
		return 0, false
	}
	cur := Step(now)
	for s := cur - Skew; s <= cur+Skew; s++ {
		// Every candidate is compared, in constant time, whether or not an
		// earlier one matched.
		if subtle.ConstantTimeCompare([]byte(Code(secret, s)), []byte(code)) == 1 && s > lastUsed {
			step, ok = s, true
		}
	}
	return step, ok
}
