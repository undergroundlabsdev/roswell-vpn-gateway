// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"sort"
	"strings"
)

// The Overview as a status page for a NOC (D378): a health strip that
// says in one look what is not up, the VPN Connections that need action
// first, and tiles whose edge shows their health.

// vpnRank is the place of a VPN Connection in the Overview's list: the
// ones that need action first.
func vpnRank(r tunnelRow) int {
	switch r.State {
	case "down":
		return 0
	case "connecting", "waiting":
		return 1
	case "p1":
		return 2
	case "up":
		if r.Parts > 1 && r.PartsUp < r.Parts {
			return 3
		}
		return 4
	case "standby":
		return 5
	}
	return 6
}

// health is the strip at the top of the Overview.
type health struct {
	Level string // ok, warn or bad
	Lines []healthLine
}

type healthLine struct{ Head, Names string }

// maxNames is how many names a line of the strip gives before "and N more".
const maxNames = 8

// nameList writes names as "a, b, c." or "a, b, and 3 more.".
func nameList(names []string) string {
	if len(names) > maxNames {
		return strings.Join(names[:maxNames], ", ") + fmt.Sprintf(", and %d more.", len(names)-maxNames)
	}
	return strings.Join(names, ", ") + "."
}

// sortAndJudge puts the VPN Connections that need action first, marks
// their rows, and makes the strip and the colours of the tiles from all
// lines (before a filter narrows them).
func sortAndJudge(p *page) {
	sort.SliceStable(p.Tunnels, func(i, j int) bool {
		ri, rj := vpnRank(p.Tunnels[i]), vpnRank(p.Tunnels[j])
		if ri != rj {
			return ri < rj
		}
		return p.Tunnels[i].Name < p.Tunnels[j].Name
	})
	var bad, partial []string
	total, standby := 0, 0
	for i := range p.Tunnels {
		r := &p.Tunnels[i]
		if r.State != "disabled" && r.State != "not on this gateway" {
			total++
		}
		if r.State == "standby" {
			standby++
		}
		switch rank := vpnRank(*r); {
		case rank <= 1:
			r.Attn = "attn bad"
			bad = append(bad, r.Name)
		case rank <= 3:
			r.Attn = "attn warn"
			partial = append(partial, r.Name)
		}
	}
	var bgpDown []string
	bgpTotal := 0
	for _, n := range p.BGP {
		if n.State == "disabled" {
			continue
		}
		bgpTotal++
		if n.State != "up" {
			bgpDown = append(bgpDown, n.Address)
		}
	}
	h := &health{Level: "ok"}
	if len(bad) > 0 {
		verb := "are"
		if len(bad) == 1 {
			verb = "is"
		}
		h.Lines = append(h.Lines, healthLine{fmt.Sprintf("%d of %d VPN Connections %s not up:", len(bad), total, verb), nameList(bad)})
		h.Level = "bad"
	}
	if len(partial) > 0 {
		head := fmt.Sprintf("%d VPN Connections are only partly up:", len(partial))
		if len(partial) == 1 {
			head = "1 VPN Connection is only partly up:"
		}
		h.Lines = append(h.Lines, healthLine{head, nameList(partial)})
		if h.Level == "ok" {
			h.Level = "warn"
		}
	}
	if len(bgpDown) > 0 {
		verb := "are"
		if len(bgpDown) == 1 {
			verb = "is"
		}
		h.Lines = append(h.Lines, healthLine{fmt.Sprintf("%d of %d BGP neighbors %s not up:", len(bgpDown), bgpTotal, verb), nameList(bgpDown)})
		h.Level = "bad"
	}
	switch {
	case len(h.Lines) > 0:
		p.Health = h
	case total > 0:
		p.Health = &health{Level: "ok", Lines: []healthLine{{allWell(total, standby), ""}}}
	}
	// The edge of a tile shows its health; a tile with nothing to judge has none.
	switch {
	case len(bad) > 0:
		p.Tiles.VPNClass = "bad"
	case len(partial) > 0:
		p.Tiles.VPNClass = "warn"
	case total > 0:
		p.Tiles.VPNClass = "ok"
	}
	switch {
	case p.Tiles.BGPTotal == 0:
	case p.Tiles.BGPUp < p.Tiles.BGPTotal:
		p.Tiles.BGPClass = "bad"
	default:
		p.Tiles.BGPClass = "ok"
	}
	switch {
	case p.Tiles.OSPFTotal == 0:
	case p.Tiles.OSPFUp < p.Tiles.OSPFTotal:
		p.Tiles.OSPFClass = "warn"
	default:
		p.Tiles.OSPFClass = "ok"
	}
}

// allWell says the strip's line when nothing needs action. A Failover
// tunnel on standby is not up, and is not a problem (D386).
func allWell(total, standby int) string {
	up := total - standby
	switch {
	case standby == 0 && total == 1:
		return "The VPN Connection is up."
	case standby == 0:
		return fmt.Sprintf("All %d VPN Connections are up.", total)
	case up == 0 && total == 1:
		return "The VPN Connection is on standby."
	case up == 0:
		return fmt.Sprintf("All %d VPN Connections are on standby.", total)
	}
	head := "1 VPN Connection is up."
	if up > 1 {
		head = fmt.Sprintf("%d VPN Connections are up.", up)
	}
	if standby == 1 {
		return head + " 1 is on standby."
	}
	return head + fmt.Sprintf(" %d are on standby.", standby)
}
