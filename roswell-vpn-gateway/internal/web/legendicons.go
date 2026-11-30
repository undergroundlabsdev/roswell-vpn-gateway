// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"html"
	"regexp"
	"strings"
)

// Every box of a form has a small picture before its heading (D231): one
// of a few, chosen by what the heading is about. It is put there after a
// page is made, so that no page has to say it for each of its boxes.

// legendIcons is tried in order; the first whose word is in the heading,
// in lower case, gives the picture.
var legendIcons = []struct{ word, icon string }{
	{"inbound", "in"}, {"outbound", "out"},
	{"timer", "clock"}, {"throttle", "clock"}, {"dampening", "clock"}, {"restart", "clock"}, {"dead peer", "clock"},
	{"bfd", "pulse"}, {"echo", "pulse"},
	{"password", "lock"}, {"authentication", "lock"}, {"identit", "lock"},
	{"encryption", "key"}, {"ike", "key"}, {"ipsec", "key"}, {"dh group", "key"}, {"key exchange", "key"},
	{"communit", "tag"}, {"attribute", "tag"}, {"tag", "tag"},
	{"dns", "globe"}, {"search domain", "globe"}, {"management service", "globe"},
	{"theme", "image"}, {"background", "image"}, {"logo", "image"},
	{"notice", "info"}, {"note", "info"},
	{"interface", "ports"}, {"vlan", "ports"}, {"gateway's end", "ports"},
	{"entries", "table"}, {"table map", "table"},
	{"match", "funnel"}, {"filter", "funnel"}, {"shortcut", "funnel"},
	{"session", "cluster"}, {"neighbor", "cluster"}, {"peer", "cluster"}, {"confederation", "cluster"}, {"reflector", "cluster"},
	{"area", "nodes"}, {"nssa", "nodes"}, {"lsa", "nodes"}, {"spf", "nodes"}, {"ospf", "nodes"}, {"stub", "nodes"}, {"protocol", "nodes"},
	{"route", "routers"}, {"network", "routers"}, {"path", "routers"}, {"next hop", "routers"}, {"proxy id", "routers"}, {"default gateway", "routers"},
	{"distance", "routers"}, {"med", "routers"}, {"advertisement", "routers"}, {"add-path", "routers"}, {"import", "routers"},
}

var legendRe = regexp.MustCompile(`<legend>([^<]+)</legend>`)

// withLegendIcons puts the picture before every heading of a box.
func withLegendIcons(page []byte) []byte {
	return legendRe.ReplaceAllFunc(page, func(m []byte) []byte {
		text := string(m[len("<legend>") : len(m)-len("</legend>")])
		low, icon := strings.ToLower(html.UnescapeString(text)), "sliders"
		for _, l := range legendIcons {
			if strings.Contains(low, l.word) {
				icon = l.icon
				break
			}
		}
		return []byte(`<legend><svg class="icon" aria-hidden="true"><use href="#i-` + icon + `"/></svg>` + text + `</legend>`)
	})
}
