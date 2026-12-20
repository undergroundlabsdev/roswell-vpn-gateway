// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package complete answers the shell's completion for the gateway's
// programs (D337). The bash script the package installs runs
// "<program> __complete <word>..." with the words typed after the
// program's name, the last one being the word to complete, and offers
// what the program prints. A program knows its words from what it is
// made of, never from a list kept beside it: vgw and vgw-init from their
// usage text (ParseUsage), the services from their flag sets (Flags).
//
// The answer is a line "words" or "files" (file names fit here as well,
// which the script adds itself), then one candidate per line, each one
// starting with the word typed so far.
package complete

import (
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// Arg is the hidden first argument that asks a program for completions.
const Arg = "__complete"

// Kind says what a value is, for the program to name candidates: Free
// (anything, nothing to offer), Files, or a kind of its own (a VPN
// Connection, a Virtual Router, ...).
type Kind string

const (
	Free  Kind = ""
	Files Kind = "files"
)

// Option is an option of a command: a flag, or one followed by a value.
type Option struct {
	Name   string // with its dashes: "--ca"
	Value  bool   // takes a value
	Kind   Kind   // of the value
	Values []string
	// After: offered once this many positional arguments are given, as
	// the usage text has it.
	After int
}

// Param is a positional argument.
type Param struct {
	Kind   Kind
	Values []string
	// Many: the last argument, which may be given again ("OUT-nnnn ..."
	// in the usage text).
	Many bool
}

// Form is one way of completing a command: its positional arguments and
// its options.
type Form struct {
	Params  []Param
	Options []Option
}

// Node is a command: its subcommands, and what may follow it.
type Node struct {
	Sub   map[string]*Node
	Forms []Form
}

// Names gives the candidates of a kind of the program's own. words are
// the words before the one being completed.
type Names func(kind Kind, words []string) []string

// Answer is what a completion offers.
type Answer struct {
	Files bool
	Words []string
}

func (n *Node) child(w string) *Node {
	if n.Sub == nil {
		n.Sub = map[string]*Node{}
	}
	if n.Sub[w] == nil {
		n.Sub[w] = &Node{}
	}
	return n.Sub[w]
}

// Merge adds what o holds to n.
func (n *Node) Merge(o *Node) {
	n.Forms = append(n.Forms, o.Forms...)
	for w, c := range o.Sub {
		n.child(w).Merge(c)
	}
}

// AddOption gives every form of n and its subcommands the option.
func (n *Node) AddOption(o Option) {
	for i := range n.Forms {
		n.Forms[i].Options = append(n.Forms[i].Options, o)
	}
	for _, c := range n.Sub {
		c.AddOption(o)
	}
}

// Walk calls f for every command (path of words) and its forms.
func (n *Node) Walk(f func(path []string, forms []Form)) { n.walk(nil, f) }

func (n *Node) walk(path []string, f func([]string, []Form)) {
	f(path, n.Forms)
	keys := make([]string, 0, len(n.Sub))
	for k := range n.Sub {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		n.Sub[k].walk(append(append([]string(nil), path...), k), f)
	}
}

// Complete says what may stand in place of the last of words, given the
// ones before it. names may be nil.
func (n *Node) Complete(words []string, names Names) Answer {
	if len(words) == 0 {
		words = []string{""}
	}
	cur, before := words[len(words)-1], words[:len(words)-1]
	if names == nil {
		names = func(Kind, []string) []string { return nil }
	}
	node, i := n, 0
	for i < len(before) && node.Sub[before[i]] != nil {
		node = node.Sub[before[i]]
		i++
	}
	rest := before[i:]
	var a Answer
	// out: subcommands and values; opts: the options that fit. The
	// options are offered for a word that starts with "-", or when
	// nothing else is.
	var out, opts []string
	if len(rest) == 0 {
		for w := range node.Sub {
			out = append(out, w)
		}
	}
	value := func(k Kind, values []string) {
		out = append(out, values...)
		if k == Files {
			a.Files = true
		} else if k != Free {
			out = append(out, names(k, before)...)
		}
	}
	for _, f := range node.Forms {
		at, used, pending, ok := f.walk(rest)
		if !ok {
			continue
		}
		if pending != nil {
			value(pending.Kind, pending.Values)
			continue
		}
		if at < len(f.Params) {
			value(f.Params[at].Kind, f.Params[at].Values)
		}
		// A last argument that may be given again is optional, as the
		// usage text writes it ("[OUT-nnnn ...]"): the options after it
		// fit before it, between and after its words.
		after := at
		if n := len(f.Params); n > 0 && f.Params[n-1].Many && at >= n-1 {
			after = n
		}
		for _, o := range f.Options {
			if !used[o.Name] && o.After <= after {
				opts = append(opts, o.Name)
			}
		}
	}
	if strings.HasPrefix(cur, "-") || (len(out) == 0 && !a.Files) {
		out = append(out, opts...)
	}
	seen := map[string]bool{}
	for _, w := range out {
		if w != "" && strings.HasPrefix(w, cur) && !seen[w] {
			seen[w] = true
			a.Words = append(a.Words, w)
		}
	}
	sort.Strings(a.Words)
	return a
}

// walk follows the words given after the command: how many positional
// arguments they hold, which options, and the option whose value comes
// next. ok is false when they do not fit the form.
func (f Form) walk(rest []string) (at int, used map[string]bool, pending *Option, ok bool) {
	used = map[string]bool{}
	for _, w := range rest {
		if pending != nil {
			pending = nil
			continue
		}
		if strings.HasPrefix(w, "-") && len(w) > 1 {
			var o *Option
			for i := range f.Options {
				if f.Options[i].Name == w {
					o = &f.Options[i]
				}
			}
			if o == nil {
				return 0, nil, nil, false
			}
			used[w] = true
			if o.Value {
				pending = o
			}
			continue
		}
		if at >= len(f.Params) {
			return 0, nil, nil, false
		}
		if at == len(f.Params)-1 && f.Params[at].Many {
			continue // the same argument again
		}
		at++
	}
	return at, used, pending, true
}

// Print writes an answer as the script reads it.
func Print(w io.Writer, a Answer) {
	if a.Files {
		fmt.Fprintln(w, "files")
	} else {
		fmt.Fprintln(w, "words")
	}
	for _, s := range a.Words {
		if !strings.ContainsAny(s, "\n\r") {
			fmt.Fprintln(w, s)
		}
	}
}

// FlagsNode is a program that takes the options of a flag set and
// nothing else.
func FlagsNode(fs *flag.FlagSet) *Node {
	f := Form{}
	fs.VisitAll(func(fl *flag.Flag) {
		b, isBool := fl.Value.(interface{ IsBoolFlag() bool })
		f.Options = append(f.Options, Option{Name: "--" + fl.Name, Value: !(isBool && b.IsBoolFlag())})
	})
	return &Node{Forms: []Form{f}}
}

// Flags answers "<program> __complete <word>..." from the program's flag
// set and ends the program; otherwise it returns at once. Call it once
// the flags are defined, before flag.Parse and before anything else.
func Flags(fs *flag.FlagSet) {
	if len(os.Args) > 1 && os.Args[1] == Arg {
		Print(os.Stdout, FlagsNode(fs).Complete(os.Args[2:], nil))
		os.Exit(0)
	}
}

// Nothing answers "<program> __complete ..." for a program that takes no
// arguments, with nothing: no file names either. Call it first in main.
func Nothing() {
	if len(os.Args) > 1 && os.Args[1] == Arg {
		Print(os.Stdout, Answer{})
		os.Exit(0)
	}
}
