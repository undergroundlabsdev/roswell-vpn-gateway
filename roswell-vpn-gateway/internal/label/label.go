// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package label holds the form of an interface label (SPEC §4, D202): a
// type and a number of exactly four digits, OUT-0001, IN-0001, TUN-0001,
// LO-0001. Every label has the same number of digits, so that labels sort
// and are found as text the way they sort and are found as numbers.
package label

import (
	"fmt"
	"regexp"
	"strconv"
)

// Max is the highest number of a label. An Outside label has a routing
// table of its own, numbered from it, and the number after 998 is the
// table of the unused interfaces.
const (
	MaxOutside = 998
	Max        = 9999
)

var (
	reNow = regexp.MustCompile(`^(OUT|IN|TUN|LO)-([0-9]{4})$`)
	// Before D202 a number was written with two digits at least and no
	// more leading zeros than that.
	reWas = regexp.MustCompile(`^(OUT|IN|TUN|LO)-([0-9]{2}|[1-9][0-9]{2,5})$`)
)

// Format writes a label.
func Format(kind string, n int) string { return fmt.Sprintf("%s-%04d", kind, n) }

// Parse reads a label of one type and returns its number.
func Parse(kind, s string) (int, bool) {
	m := reNow.FindStringSubmatch(s)
	if m == nil || m[1] != kind {
		return 0, false
	}
	n, _ := strconv.Atoi(m[2])
	max := Max
	if kind == "OUT" {
		max = MaxOutside
	}
	return n, n >= 1 && n <= max
}

// Canon writes a label of the form of before D202 the way it is written
// now: OUT-01 is OUT-0001. Anything else is returned as it is, whether it
// is a label already or no label at all.
func Canon(s string) string {
	if reNow.MatchString(s) {
		return s
	}
	m := reWas.FindStringSubmatch(s)
	if m == nil {
		return s
	}
	n, err := strconv.Atoi(m[2])
	if err != nil || n < 1 || n > Max {
		return s
	}
	return Format(m[1], n)
}
