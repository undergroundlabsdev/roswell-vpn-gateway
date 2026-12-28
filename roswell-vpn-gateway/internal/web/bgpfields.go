// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"fmt"
	"html"
	"html/template"
	"net/http"
	"strconv"
	"strings"

	"roswell-vpn-gateway/internal/bgpopt"
)

// The fields of the settings in the table of package bgpopt (D211) are
// made here, one way for every kind, and read back the same way. A field
// is named <prefix><key>.

// optFields returns the fields of one tab of a scope, a box per section.
// more is added to the heading of each box (the family, on a page that
// shows both).
func optFields(scope, tab string, set bgpopt.Set, prefix, more string, d *netData, vr string) template.HTML {
	return optFieldsFrom(scope, tab, set, prefix, more, d, vr, nil)
}

// optFieldsFrom is optFields for a neighbor that uses a peer profile
// (D393): a field that the neighbor leaves empty shows the value that it
// gets from the profile, not the routing daemon's default. prof is nil for
// a neighbor with no peer profile, and for every other object.
func optFieldsFrom(scope, tab string, set bgpopt.Set, prefix, more string, d *netData, vr string, prof *netPeerProfile) template.HTML {
	var b strings.Builder
	esc := html.EscapeString
	// from is the value of a setting in the peer profile, as an empty
	// field shows it; empty when the profile does not set it.
	from := func(o *bgpopt.Opt) string {
		if prof == nil {
			return ""
		}
		var ps bgpopt.Set
		switch {
		case scope == string(bgpopt.ScopePeer):
			ps = prof.Options
		case prefix == "v6.":
			ps = prof.IPv6
		default:
			ps = prof.IPv4
		}
		if !ps.Has(o.Key) {
			return ""
		}
		v := ps.Show(o.Key)
		switch o.Kind {
		case bgpopt.Bool:
			v = "Enabled"
		case bgpopt.Tri:
			v = map[string]string{"on": "Enabled", "off": "Disabled"}[ps.Tri(o.Key)]
		case bgpopt.Enum:
			for _, c := range o.Choices {
				if c.Value == v {
					v = c.Label
				}
			}
		}
		if v == "" {
			return ""
		}
		return "from " + prof.Name + ": " + v
	}
	section, open := "", false
	for _, o := range bgpopt.Options(bgpopt.Scope(scope)) {
		if o.Tab != tab || o.Hidden {
			continue
		}
		if !open || o.Section != section {
			if open {
				b.WriteString("</fieldset>\n")
			}
			section, open = o.Section, true
			// A box whose title would only repeat its tab has none
			// (D215); on a page that shows both families it names the family.
			switch title := strings.TrimPrefix(o.Section+more, " · "); title {
			case "":
				b.WriteString("<fieldset>\n")
			default:
				b.WriteString("<fieldset><legend>" + esc(title) + "</legend>\n")
			}
		}
		name, id := prefix+o.Key, "f-"+strings.ReplaceAll(prefix, ".", "-")+o.Key
		if o.When != "" {
			b.WriteString(`<div class="dep" data-when="` + esc(prefix+o.When) + `">`)
		}
		hint := func() {
			text := o.Hint
			// A setting of OSPF that only one of its versions has says so.
			if strings.HasPrefix(scope, "ospf") {
				switch {
				case o.V4Only():
					text = strings.TrimSpace(text + " Only for OSPFv2.")
				case o.V6Only():
					text = strings.TrimSpace(text + " Only for OSPFv3.")
				}
			}
			// A field that takes numbers says which ones (D259).
			if (o.Kind == bgpopt.Int || (o.Kind == bgpopt.List && o.Ref == "")) && o.Max > 0 {
				text = strings.TrimSpace(text + fmt.Sprintf(" Range: %d to %d.", o.Min, o.Max))
			}
			if text != "" {
				b.WriteString(`<p class="hint">` + esc(text) + "</p>\n")
			}
		}
		choose := func(empty string, values, labels []string) {
			// Few and short choices are shown all at once, as buttons, by
			// the page's script (D219); without it, a list as before.
			seg := ""
			if (o.Kind == bgpopt.Tri || o.Kind == bgpopt.Enum) && len(values) <= 3 && len(strings.Join(labels, "")) <= 44 {
				seg = " data-seg"
				if o.Kind == bgpopt.Tri {
					seg += ` data-seg-default`
				}
			}
			b.WriteString(`<label for="` + id + `">` + esc(o.Label) + `</label><div class="row narrow"><select id="` + id + `" name="` + esc(name) + `"` + seg + `>`)
			if f := from(o); f != "" {
				empty = f
			}
			b.WriteString(`<option value="">` + esc(empty) + `</option>`)
			cur := set.Show(o.Key)
			if o.Kind == bgpopt.Tri {
				cur = set.Tri(o.Key)
			}
			found := cur == ""
			for i, v := range values {
				sel := ""
				if v == cur {
					sel, found = " selected", true
				}
				b.WriteString(`<option value="` + esc(v) + `"` + sel + `>` + esc(labels[i]) + `</option>`)
			}
			if !found {
				b.WriteString(`<option value="` + esc(cur) + `" selected>` + esc(cur) + ` (no longer there)</option>`)
			}
			b.WriteString("</select></div>\n")
		}
		switch o.Kind {
		case bgpopt.Bool:
			checked := ""
			if set.Bool(o.Key) || set.Show(o.Key) == "1" {
				checked = " checked"
			}
			b.WriteString(`<label class="check"><input type="checkbox" name="` + esc(name) + `" value="1"` + checked + `><span>` + esc(o.Label) + "</span></label>\n")
			// A setting of this kind is on when the neighbor or its peer
			// profile switches it on.
			if f := from(o); f != "" && checked == "" {
				b.WriteString(`<p class="hint">` + esc("This setting is on for this neighbor: the peer profile "+prof.Name+" enables it.") + "</p>\n")
			}
		case bgpopt.Tri:
			choose("Default", []string{"on", "off"}, []string{"Enabled", "Disabled"})
		case bgpopt.Enum:
			var vs, ls []string
			for _, c := range o.Choices {
				vs, ls = append(vs, c.Value), append(ls, c.Label)
			}
			choose("Not set", vs, ls)
		case bgpopt.Ref:
			var names []string
			switch o.Ref {
			case bgpopt.RefRouteMap:
				for _, m := range d.RouteMaps {
					names = append(names, m.Name)
				}
			case bgpopt.RefPrefixList:
				for _, l := range d.PrefixLists {
					names = append(names, l.Name)
				}
			case bgpopt.RefBFD:
				for _, f := range d.BFDProfiles {
					names = append(names, f.Name)
				}
			case bgpopt.RefASPath:
				for _, l := range d.ASPathLists {
					names = append(names, l.Name)
				}
			case bgpopt.RefCommunity, bgpopt.RefLargeCommunity, bgpopt.RefExtCommunity:
				kind := map[string]string{bgpopt.RefCommunity: "standard", bgpopt.RefLargeCommunity: "large", bgpopt.RefExtCommunity: "extended"}[o.Ref]
				for _, l := range d.CommunityLists {
					if l.Kind == kind {
						names = append(names, l.Name)
					}
				}
			}
			empty := o.Empty
			if empty == "" {
				empty = "none"
			}
			choose(empty, names, names)
		case bgpopt.List:
			if o.Ref == bgpopt.RefVR {
				b.WriteString(`<div class="label">` + esc(o.Label) + "</div>\n")
				n := 0
				for _, v := range d.VRs {
					if v.Name == vr {
						continue
					}
					n++
					checked := ""
					if has(set.Strs(o.Key), v.Name) || has(strings.Fields(set.Show(o.Key)), v.Name) {
						checked = " checked"
					}
					b.WriteString(`<label class="check"><input type="checkbox" name="` + esc(name) + `" value="` + esc(v.Name) + `"` + checked + `><span>` + esc(v.Name) + "</span></label>\n")
				}
				if n == 0 {
					b.WriteString(`<p class="muted small">There is no other Virtual Router.</p>` + "\n")
				}
				break
			}
			fallthrough
		default: // Int, Text, and a List of numbers
			mode := ""
			if o.Kind == bgpopt.Int {
				mode = ` inputmode="numeric"`
			}
			empty := o.Empty
			if f := from(o); f != "" {
				empty = f
			}
			b.WriteString(`<label for="` + id + `">` + esc(o.Label) + `</label><input class="narrow" id="` + id + `" name="` + esc(name) + `" type="text" spellcheck="false"` + mode +
				` placeholder="` + esc(empty) + `" value="` + esc(set.Show(o.Key)) + `">` + "\n")
		}
		hint()
		if o.When != "" {
			b.WriteString("</div>\n")
		}
	}
	if open {
		b.WriteString("</fieldset>\n")
	}
	return template.HTML(b.String())
}

// optRead reads the fields of some tabs of a scope from a form (all tabs
// when none is named) into keep, which holds the settings of the other
// tabs. The values are as typed: the API checks them.
func optRead(r *http.Request, scope bgpopt.Scope, prefix string, keep bgpopt.Set, tabs ...string) bgpopt.Set {
	_ = r.ParseForm()
	out := bgpopt.Set{}
	for k, v := range keep {
		out[k] = v
	}
	for _, o := range bgpopt.Options(scope) {
		// A setting the page does not offer stays as it is (D258).
		if (len(tabs) > 0 && !has(tabs, o.Tab)) || o.Hidden {
			continue
		}
		delete(out, o.Key)
		vals := r.PostForm[prefix+o.Key]
		v := ""
		if len(vals) > 0 {
			v = strings.TrimSpace(vals[0])
		}
		switch {
		case o.Kind == bgpopt.Bool:
			if v != "" {
				out[o.Key] = true
			}
		case o.Kind == bgpopt.List && len(vals) > 1:
			out[o.Key] = vals
		case v != "":
			out[o.Key] = v
		}
	}
	return out
}

// tidy brings the settings of a BGP instance, as the API gave them, to
// the form the fields show (numbers come as floating point from JSON).
func (b *netBGP) tidy() {
	fix := func(scope bgpopt.Scope, s *bgpopt.Set) {
		*s, _ = bgpopt.Clean(scope, *s)
		if *s == nil {
			*s = bgpopt.Set{}
		}
	}
	peer := func(p *netPeer) {
		fix(bgpopt.ScopePeer, &p.Options)
		fix(bgpopt.ScopePeerAF, &p.IPv4)
		fix(bgpopt.ScopePeerAF, &p.IPv6)
	}
	fix(bgpopt.ScopeInstance, &b.Options)
	fix(bgpopt.ScopeInstanceAF, &b.IPv4)
	fix(bgpopt.ScopeInstanceAF, &b.IPv6)
	for i := range b.Networks {
		fix(bgpopt.ScopeNetwork, &b.Networks[i].Options)
	}
	for i := range b.Aggregates {
		fix(bgpopt.ScopeAggregate, &b.Aggregates[i].Options)
	}
	for i := range b.Neighbors {
		peer(&b.Neighbors[i].netPeer)
	}
	if b.RedMaps == nil {
		b.RedMaps = map[string]string{}
	}
	if b.RedMetrics == nil {
		b.RedMetrics = map[string]uint32{}
	}
}

// tidyProfiles does for the profiles what tidy does for an instance.
func (d *netData) tidyProfiles() {
	for i := range d.PeerProfiles {
		p := &d.PeerProfiles[i].netPeer
		for scope, set := range map[bgpopt.Scope]*bgpopt.Set{bgpopt.ScopePeer: &p.Options} {
			*set, _ = bgpopt.Clean(scope, *set)
		}
		p.IPv4, _ = bgpopt.Clean(bgpopt.ScopePeerAF, p.IPv4)
		p.IPv6, _ = bgpopt.Clean(bgpopt.ScopePeerAF, p.IPv6)
		for _, set := range []*bgpopt.Set{&p.Options, &p.IPv4, &p.IPv6} {
			if *set == nil {
				*set = bgpopt.Set{}
			}
		}
	}
	for i := range d.BFDProfiles {
		if d.BFDProfiles[i].Options, _ = bgpopt.Clean(bgpopt.ScopeBFD, d.BFDProfiles[i].Options); d.BFDProfiles[i].Options == nil {
			d.BFDProfiles[i].Options = bgpopt.Set{}
		}
	}
}

func (d *netData) peerProfile(name string) *netPeerProfile {
	for i := range d.PeerProfiles {
		if name != "" && d.PeerProfiles[i].Name == name {
			return &d.PeerProfiles[i]
		}
	}
	return nil
}

// Maps returns the route maps of a neighbor in one direction ("in",
// "out"), over both families and with those of its peer profile.
// PeerProfile returns the peer profile with a name, for the page of a
// neighbor; nil when the neighbor has none.
func (d *netData) PeerProfile(name string) *netPeerProfile { return d.peerProfile(name) }

// BFDOn reports whether BFD is on for a neighbor: by its own setting or by
// its peer profile's (D393). The Neighbors list marks it.
func (d *netData) BFDOn(n netNeighbor) bool {
	if n.BFD {
		return true
	}
	g := d.peerProfile(n.Profile)
	return g != nil && g.BFD
}

func (d *netData) Maps(n netNeighbor, dir string) []string {
	var out []string
	add := func(p *netPeer) {
		for _, set := range []bgpopt.Set{p.IPv4, p.IPv6} {
			if m := set.Str("route_map_" + dir); m != "" && !has(out, m) {
				out = append(out, m)
			}
		}
	}
	add(&n.netPeer)
	if g := d.peerProfile(n.Profile); g != nil {
		add(&g.netPeer)
	}
	return out
}

// AS returns the AS of a neighbor as the list shows it: its own, or that
// of its peer profile.
func (d *netData) AS(n netNeighbor) string {
	p := &n.netPeer
	if g := d.peerProfile(n.Profile); g != nil && p.RemoteAS == 0 && !p.Options.Has("remote_as_type") {
		p = &g.netPeer
	}
	return p.AS()
}

// AS is the AS of a neighbor or peer profile, as a number or by kind.
func (p *netPeer) AS() string {
	if p.RemoteAS != 0 {
		return strconv.FormatUint(uint64(p.RemoteAS), 10)
	}
	return p.Options.Str("remote_as_type")
}

// Summary says what a BFD profile sets, for the list.
func (f netBFD) Summary() string {
	var out []string
	for _, o := range bgpopt.Options(bgpopt.ScopeBFD) {
		if f.Options.Has(o.Key) {
			if o.Kind == bgpopt.Bool {
				out = append(out, o.Label)
			} else {
				out = append(out, o.Label+" "+f.Options.Show(o.Key))
			}
		}
	}
	return strings.Join(out, " · ")
}

// Flags are the settings of an entry that are set, as words for a list.
func (e netEntry) Flags(scope string) string {
	var out []string
	for _, o := range bgpopt.Options(bgpopt.Scope(scope)) {
		if !e.Options.Has(o.Key) {
			continue
		}
		if o.Kind == bgpopt.Bool {
			out = append(out, strings.ToLower(o.Label[:1])+o.Label[1:])
		} else {
			out = append(out, strings.ToLower(o.Label[:1])+o.Label[1:]+" "+e.Options.Show(o.Key))
		}
	}
	return strings.Join(out, " · ")
}

// BFD is one field on the pages (D393): off, on with the default timers,
// or on with a BFD profile. In the configuration it is the pair of before:
// the switch, and the profile among the further settings.

// bfdChoice is that pair as the field has it.
func bfdChoice(on bool, set bgpopt.Set) string {
	switch p := set.Str("bfd_profile"); {
	case !on:
		return "off"
	case p != "":
		return "profile:" + p
	}
	return "on"
}

// BFDChoice is what the field BFD of a BGP neighbor or peer profile shows.
func (p netPeer) BFDChoice() string { return bfdChoice(p.BFD, p.Options) }

// BFDChoice is what the field BFD of an OSPF interface shows.
func (o netOSPFIface) BFDChoice() string { return bfdChoice(o.BFD, o.Options) }

// readBFD reads the field BFD of a form into the switch and the profile.
// A form of before D393 had a box and the profile as a setting of its own.
func readBFD(r *http.Request, set bgpopt.Set) (bool, bgpopt.Set) {
	if set == nil {
		set = bgpopt.Set{}
	}
	delete(set, "bfd_profile")
	choice, sent := r.PostForm["bfd_choice"]
	switch {
	case !sent:
		if p := strings.TrimSpace(r.PostFormValue("o.bfd_profile")); p != "" {
			set["bfd_profile"] = p
		}
		return r.PostFormValue("bfd") != "", set
	case len(choice) > 0 && choice[0] == "on":
		return true, set
	case len(choice) > 0 && strings.HasPrefix(choice[0], "profile:"):
		set["bfd_profile"] = strings.TrimPrefix(choice[0], "profile:")
		return true, set
	}
	return false, set
}
