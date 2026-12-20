// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package complete

import (
	"fmt"
	"strings"
	"unicode"
)

// KindOf says what a placeholder of the usage text stands for: its text
// ("<file>", "VPN", "VR-nn|OUT-nn", ...) and the words of the command it
// belongs to. ok false: a placeholder the program has not said anything
// about, which ParseUsage reports.
type KindOf func(path []string, placeholder string) (k Kind, ok bool)

// ParseUsage reads the commands of a usage text. A command is a line
// that starts with two spaces and then prefix ("vgw ", or "" when the
// lines name the subcommands alone); lines indented further continue a
// description, and lines that start otherwise are headings. On a
// command's line come
//
//	words              the command and its subcommands; a|b|c: one of them
//	<name>, NAME       a positional argument
//	[name]             one that may be left out
//	--opt, --opt X     an option, which is a flag or takes the value X
//	[--opt], [--opt X] the same, which may be left out
//	--opt a|b|c        an option whose value is one of these words
//
// and then the description: after two spaces, after a word that follows
// an argument or an option, or at the column where the other lines'
// descriptions start. The tree is returned whole even with an error,
// which names the placeholders kind knows nothing about.
func ParseUsage(text, prefix string, kind KindOf) (*Node, error) {
	lines := commandLines(text, prefix)
	col := descriptionColumn(lines)
	root := &Node{}
	var unknown []string
	seen := map[string]bool{}
	for _, l := range lines {
		toks := syntax(l, col)
		// The words: every command the line names (a|b|c: three).
		paths := [][]string{nil}
		start := 0
		for ; start < len(toks) && !placeholder(toks[start]) && !strings.HasPrefix(toks[start], "-") && !strings.HasPrefix(toks[start], "["); start++ {
			var next [][]string
			for _, p := range paths {
				for _, w := range strings.Split(toks[start], "|") {
					next = append(next, append(append([]string(nil), p...), w))
				}
			}
			paths = next
		}
		// Then the arguments and options, for each command: what a
		// placeholder is may depend on the command.
		for _, path := range paths {
			lookup := func(ph string) Kind {
				if kind == nil {
					return Free
				}
				k, ok := kind(path, ph)
				if u := fmt.Sprintf("%q in %q", ph, strings.TrimSpace(l.text)); !ok && !seen[u] {
					seen[u] = true
					unknown = append(unknown, u)
				}
				return k
			}
			form := Form{}
		args:
			for i := start; i < len(toks); i++ {
				t := toks[i]
				switch {
				case strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]"):
					in := strings.TrimSpace(t[1 : len(t)-1])
					if strings.HasPrefix(in, "-") {
						name, val, _ := strings.Cut(in, " ")
						form.Options = append(form.Options, option(name, strings.TrimSpace(val), len(form.Params), lookup))
					} else {
						// "[OUT-nnnn ...]": the argument may be given again.
						in, many := strings.CutSuffix(in, " ...")
						form.Params = append(form.Params, Param{Kind: lookup(in), Many: many})
					}
				case strings.HasPrefix(t, "-"):
					val := ""
					if i+1 < len(toks) && placeholder(toks[i+1]) {
						val = toks[i+1]
						i++
					}
					form.Options = append(form.Options, option(t, val, len(form.Params), lookup))
				case placeholder(t):
					form.Params = append(form.Params, Param{Kind: lookup(strings.TrimSuffix(strings.TrimPrefix(t, "<"), ">"))})
				default:
					// A word after an argument: the description.
					break args
				}
			}
			n := root
			for _, w := range path {
				n = n.child(w)
			}
			n.Forms = append(n.Forms, form)
		}
	}
	if len(unknown) > 0 {
		return root, fmt.Errorf("placeholders with no kind: %s", strings.Join(unknown, ", "))
	}
	return root, nil
}

// option is "--name" with the text of its value, if any.
func option(name, val string, after int, lookup func(string) Kind) Option {
	o := Option{Name: name, After: after}
	if val == "" {
		return o
	}
	o.Value = true
	if placeholder(val) {
		o.Kind = lookup(strings.TrimSuffix(strings.TrimPrefix(val, "<"), ">"))
	} else {
		o.Values = strings.Split(val, "|")
	}
	return o
}

// placeholder: <name>, or a word in capitals (VPN, ADDRESS|NAME, OUT-0001).
func placeholder(t string) bool {
	if strings.HasPrefix(t, "<") {
		return true
	}
	for _, r := range t {
		return unicode.IsUpper(r)
	}
	return false
}

type line struct {
	text string // without the two spaces and the prefix
	col  int    // where text starts on the line
}

func commandLines(text, prefix string) []line {
	var out []line
	for _, l := range strings.Split(text, "\n") {
		if !strings.HasPrefix(l, "  ") || strings.HasPrefix(l, "   ") || !strings.HasPrefix(l[2:], prefix) {
			continue
		}
		out = append(out, line{text: l[2+len(prefix):], col: 2 + len(prefix)})
	}
	return out
}

// descriptionColumn is the column where most descriptions start, after
// two spaces or more.
func descriptionColumn(lines []line) int {
	count := map[int]int{}
	for _, l := range lines {
		if i := strings.Index(l.text, "  "); i >= 0 {
			j := i
			for j < len(l.text) && l.text[j] == ' ' {
				j++
			}
			if j < len(l.text) {
				count[l.col+j]++
			}
		}
	}
	best := -1
	for c, n := range count {
		if best < 0 || n > count[best] || (n == count[best] && c < best) {
			best = c
		}
	}
	return best
}

// syntax splits a command's line into its tokens, up to the description.
func syntax(l line, col int) []string {
	var toks []string
	var cur strings.Builder
	depth, spaces := 0, 0
	for i, r := range l.text {
		if depth == 0 && r == ' ' {
			spaces++
			if cur.Len() > 0 {
				toks = append(toks, cur.String())
				cur.Reset()
			}
			if spaces >= 2 {
				return toks
			}
			continue
		}
		// A word that starts where the descriptions start, after a single
		// space, begins this line's description.
		if depth == 0 && cur.Len() == 0 && spaces == 1 && l.col+i == col && unicode.IsLower(r) {
			return toks
		}
		spaces = 0
		switch r {
		case '<', '[':
			depth++
		case '>', ']':
			depth--
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		toks = append(toks, cur.String())
	}
	return toks
}
