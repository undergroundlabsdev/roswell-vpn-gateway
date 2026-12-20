// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package complete

import (
	"bytes"
	"flag"
	"slices"
	"strings"
	"testing"
	"time"
)

// row is a line of a usage text: the description at column 34, as vgw's.
func row(syntax, desc string) string {
	s := "  " + syntax
	for len(s) < 34 {
		s += " "
	}
	return s + desc
}

var sample = strings.Join([]string{
	"Usage: tool <command>",
	"",
	"Things",
	row("tool show items", "the items"),
	row("tool show item <id>", "one of them"),
	// a description at the column, after one space only
	"  tool keeping mine|theirs|nobody after a quarrel: whose stay",
	// a word after an argument
	"  tool pick <a> <b> the pair",
	row("tool a|b go <name>", "both"),
	row("tool get <file> [--as <fmt>]", "a file"),
	"  tool run [--fast] [--level low|high] TARGET",
	"                                  TARGET: where it runs",
	"  tool wide <first> <second> <third> <fourth> <fifth>",
	"  tool version",
	"",
}, "\n")

func kinds(path []string, ph string) (Kind, bool) {
	switch ph {
	case "file":
		return Files, true
	case "id":
		return "id", true
	case "a", "b", "name", "fmt", "TARGET", "first", "second", "third", "fourth", "fifth":
		return Free, true
	}
	return Free, false
}

func words(n *Node, line string, names Names) string {
	a := n.Complete(strings.Split(line, " "), names)
	s := strings.Join(a.Words, " ")
	if a.Files {
		s += " (files)"
	}
	return s
}

func TestParseUsage(t *testing.T) {
	n, err := ParseUsage(sample, "tool ", kinds)
	if err != nil {
		t.Fatal(err)
	}
	names := func(k Kind, before []string) []string {
		if k == "id" {
			return []string{"7", "8"}
		}
		return nil
	}
	for _, c := range []struct{ line, want string }{
		{"", "a b get keeping pick run show version wide"},
		{"show ", "item items"},
		{"show item ", "7 8"},
		{"show item 7 ", ""},
		{"keeping ", "mine nobody theirs"}, // "after" is the description: at its column
		{"keeping mine ", ""},              // and not a subcommand
		{"pick x ", ""},                    // "the pair" neither
		{"a ", "go"},                       // a|b in the middle: both lead on
		{"b go ", ""},                      //
		{"get ", " (files)"},               // file names
		{"get f ", "--as"},                 // its option once the file is named
		{"get f --as ", ""},                // a value of no kind
		{"run ", "--fast --level"},         // TARGET has nothing to offer
		{"run --level ", "high low"},
		{"run --level low -", "--fast"},
		{"run x y ", ""}, // more than it takes
		{"wide 1 2 3 4 ", ""},
	} {
		if got := words(n, c.line, names); got != c.want {
			t.Errorf("%q: got %q, want %q", c.line, got, c.want)
		}
	}
}

// "[NAME ...]": the argument may be given again, and the options after
// it fit anywhere around it (D340's "vgw restart ike [OUT-nnnn ...]").
func TestParseUsageMany(t *testing.T) {
	text := "Usage:\n  tool restart ike [NAME ...] [--replaced] [--yes]  restart them\n"
	n, err := ParseUsage(text, "tool ", func(path []string, ph string) (Kind, bool) { return "out", ph == "NAME" })
	if err != nil {
		t.Fatal(err)
	}
	names := func(k Kind, before []string) []string {
		if k == "out" {
			return []string{"OUT-0001", "OUT-0002"}
		}
		return nil
	}
	for _, c := range []struct{ line, want string }{
		{"restart ike ", "OUT-0001 OUT-0002"},
		{"restart ike -", "--replaced --yes"},
		{"restart ike OUT-0001 ", "OUT-0001 OUT-0002"},
		{"restart ike OUT-0001 OUT-0002 ", "OUT-0001 OUT-0002"},
		{"restart ike OUT-0001 --yes -", "--replaced"},
		{"restart ike --yes OUT-0002 ", "OUT-0001 OUT-0002"},
	} {
		if got := words(n, c.line, names); got != c.want {
			t.Errorf("%q: got %q, want %q", c.line, got, c.want)
		}
	}
}

func TestParseUsageUnknown(t *testing.T) {
	_, err := ParseUsage(sample, "tool ", func(path []string, ph string) (Kind, bool) { return Free, ph != "fmt" })
	if err == nil || !strings.Contains(err.Error(), `"fmt"`) {
		t.Errorf("%v", err)
	}
}

func TestFlags(t *testing.T) {
	fs := flag.NewFlagSet("d", flag.ContinueOnError)
	fs.Bool("once", false, "")
	fs.Duration("every", time.Second, "")
	fs.String("mode", "", "")
	n := FlagsNode(fs)
	for _, c := range []struct{ line, want string }{
		{"", "--every --mode --once"},
		{"--o", "--once"},
		{"--once ", "--every --mode"},
		{"--every ", ""}, // its value
		{"--every 5s ", "--mode --once"},
		{"x ", ""}, // no arguments
	} {
		if got := words(n, c.line, nil); got != c.want {
			t.Errorf("%q: got %q, want %q", c.line, got, c.want)
		}
	}
}

func TestPrint(t *testing.T) {
	var b bytes.Buffer
	Print(&b, Answer{Files: true, Words: []string{"a", "b\nc"}})
	if b.String() != "files\na\n" {
		t.Errorf("%q", b.String())
	}
	b.Reset()
	Print(&b, Answer{})
	if b.String() != "words\n" {
		t.Errorf("%q", b.String())
	}
}

func TestMergeAddOption(t *testing.T) {
	a, _ := ParseUsage("  x one\n", "x ", nil)
	b, _ := ParseUsage("  x two <n>\n", "x ", nil)
	b.AddOption(Option{Name: "--other"})
	a.Merge(b)
	if got := words(a, "", nil); got != "one two" {
		t.Errorf("%q", got)
	}
	if got := words(a, "two ", nil); got != "--other" {
		t.Errorf("%q", got)
	}
	var paths []string
	a.Walk(func(p []string, f []Form) { paths = append(paths, strings.Join(p, " ")) })
	if !slices.Equal(paths, []string{"", "one", "two"}) {
		t.Errorf("%q", paths)
	}
}
