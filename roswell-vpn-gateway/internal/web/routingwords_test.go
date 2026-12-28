// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"net/url"
	"strings"
	"testing"
)

// The words of the routing pages (D390, from the structure review).

// The Neighbors tab of BGP shows the state of the session as the protocol
// names it, after the gateway's word, when the neighbor is not up: as the
// Overview and the Status page do.
func TestBGPNeighborsTabShowsTheStateOfTheSession(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	if body := b.do("GET", "/routing/bgp?vr=VR-01", nil, "").Body.String(); strings.Contains(body, `<span class="muted small">Established</span>`) {
		t.Error("a neighbor that is up has the protocol's word, which says nothing more")
	}
	api.more = func(method, path string, body any) (int, any, bool) {
		if path != "/api/v1/status" {
			return 0, nil, false
		}
		return 200, map[string]any{"bgp": []map[string]any{{"virtual_router": "VR-01", "address": "169.254.1.2", "remote_as": 64512, "state": "down", "detail": "Idle (PfxCt)", "since": "00:12:40"}}}, true
	}
	body := b.do("GET", "/routing/bgp?vr=VR-01", nil, "").Body.String()
	if !strings.Contains(body, `<span class="state down">down</span> <span class="muted small">Idle (PfxCt)</span>`) {
		t.Error("the Neighbors tab does not show the state of the session of a neighbor that is down")
	}
}

// One sentence about BFD on a BGP neighbor and on an OSPF interface. It
// names the detection time of the profile: "less than one second" is not
// true for three of the built-in profiles.
func TestBFDHasOneSentence(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	const sentence = "finds a failure of the path to the neighbor in the detection time of the BFD profile (default: 300 ms x 3). The neighbor must also run BFD."
	const hint = "To make a profile, go to Routing Profiles,"
	for what, path := range map[string]string{"a BGP neighbor": "/routing/bgp/neighbor?vr=VR-01&index=0", "an OSPF interface": "/routing/ospf/interface?vr=VR-01&index=0"} {
		body := b.do("GET", path, nil, "").Body.String()
		for _, want := range []string{sentence, hint} {
			if !strings.Contains(body, want) {
				t.Errorf("the page of %s lacks %q", what, want)
			}
		}
		for _, not := range []string{"less than one second", "sub-second", "Used when BFD is selected", "Used when BFD is enabled"} {
			if strings.Contains(body, not) {
				t.Errorf("the page of %s still says %q", what, not)
			}
		}
	}
	body := b.do("GET", "/routing-profiles/bfd-profiles", nil, "").Body.String()
	if !strings.Contains(body, "A BGP neighbor, a peer profile or an OSPF interface with BFD can name a BFD profile.") {
		t.Error("the lead of BFD Profiles does not name the OSPF interface")
	}
}

// The type of an OSPF area has the words of the form in the list too:
// Normal, Stub, Totally stubby, NSSA, Totally NSSA.
func TestOSPFAreaTypeHasOneSetOfWords(t *testing.T) {
	for _, c := range []struct {
		kind  string
		total bool
		want  string
	}{{"", false, "Normal"}, {"stub", false, "Stub"}, {"stub", true, "Totally stubby"}, {"nssa", false, "NSSA"}, {"nssa", true, "Totally NSSA"}} {
		if got := (netOSPFArea{Type: c.kind, NoSummary: c.total}).KindText(); got != c.want {
			t.Errorf("type %q, no summaries %v: %q, want %q", c.kind, c.total, got, c.want)
		}
	}
	b, _, _ := newBrowser(t, true)
	b.in()
	body := b.do("GET", "/routing/ospf?vr=VR-01&tab=areas", nil, "").Body.String()
	if !strings.Contains(body, "Totally stubby") || strings.Contains(body, "default route only") || strings.Contains(body, "ordinary") {
		t.Error("the Areas tab does not use the words of the form")
	}
}

// A number field that a page template writes itself ends its hint with the
// range of the check, as a field of the option table does (D259, D390).
func TestHandWrittenNumberFieldsGiveTheirRange(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	for path, wants := range map[string][]string{
		"/routing/bgp/neighbor?vr=VR-01&index=0": {"The AS number of the neighbor. Range: 1 to 4294967295.", "Only for a neighbor in a different AS (eBGP). Range: 1 to 255.",
			"in place of the AS number of the Virtual Router. Only for a neighbor in a different AS (eBGP). Range: 1 to 4294967295.", "Range of the hold time: 3 to 65535.",
			"Seconds between two tries to connect to the neighbor. Range: 1 to 65535.", "Seconds between two updates to the neighbor. Range: 0 to 600."},
		"/routing/bgp?vr=VR-01&tab=settings": {"Range of the hold time: 3 to 65535.", "connect again. Range: 1 to 4095.", "a neighbor that restarts. Range: 1 to 4095.",
			"If this is empty, the routing daemon selects the router ID. Type the router ID in the format of an IPv4 address."},
		"/routing/ospf/interface?vr=VR-01&index=0": {"OSPF calculates the cost from the speed of the interface. Range: 1 to 65535.", "at least two times the hello interval. Range: 1 to 65535.",
			"The routers on the link must use the same key ID. Range: 1 to 255."},
		"/routing/ospf?vr=VR-01&tab=settings": {"If this is empty, the routing daemon selects the router ID. Type the router ID in the format of an IPv4 address.", `placeholder="selected automatically"`},
	} {
		body := b.do("GET", path, nil, "").Body.String()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
	}
}

// On the Set tab of a route map rule, each kind of community says "add" or
// "replace" by a choice of the same two words after its field (D390):
// before, Communities had a box "Replace" and Large Communities a box "Add".
func TestCommunitiesSayAddOrReplaceInOneWay(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/routing-profiles/route-map/rule?name=BY-MARK&index=0", nil, "").Body.String()
	for _, want := range []string{`<select id="cm" name="communities_mode" data-seg>`, `<option value="add" selected>Add to them</option>`, `<option value="replace">Replace them</option>`,
		"For example 65001:100, or a name such as no-export. Put spaces between them.", "Large Communities of the Route", ">Add to them</option>", ">Replace them</option>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the Set tab lacks %q", want)
		}
	}
	for _, not := range []string{`name="replace_communities"`, "Add to the Large Communities"} {
		if strings.Contains(body, not) {
			t.Errorf("the Set tab still has %q", not)
		}
	}
	for mode, sent := range map[string]string{"replace": `"replace_communities":true`, "add": `"replace_communities":false`} {
		api.gone = ""
		b.do("POST", "/routing-profiles/route-map/rule", url.Values{"csrf": {csrf}, "name": {"BY-MARK"}, "index": {"0"}, "action": {"save"}, "rule_action": {"permit"},
			"set_communities": {"65001:100"}, "communities_mode": {mode}}, own)
		if !strings.Contains(api.gone, sent) {
			t.Errorf("the choice %q: sent lacks %s:\n%s", mode, sent, api.gone)
		}
	}
}

// A neighbor that uses a peer profile shows, in each empty field, the value
// that it gets from the profile (D393): before, an empty field showed the
// routing daemon's default ("no limit"), which was not true.
func TestANeighborShowsTheValuesOfItsPeerProfile(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	// 169.254.1.6 uses the peer profile AWS, which has a prefix limit of 100.
	page := b.do("GET", "/routing/bgp/neighbor?vr=VR-01&index=1", nil, "").Body.String()
	for _, want := range []string{`name="v4.max_prefix" type="text" spellcheck="false" inputmode="numeric" placeholder="from AWS: 100"`,
		"An empty field shows the value that the neighbor gets from the peer profile.", "The peer profile cannot give the Update Source interface"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of a neighbor with a peer profile lacks %q", want)
		}
	}
	// A neighbor with no peer profile shows the defaults, as before.
	page = b.do("GET", "/routing/bgp/neighbor?vr=VR-01&index=0", nil, "").Body.String()
	if !strings.Contains(page, `name="v4.max_prefix" type="text" spellcheck="false" inputmode="numeric" placeholder="no limit"`) || strings.Contains(page, "from AWS") {
		t.Error("a neighbor with no peer profile does not show the defaults")
	}
	// The Neighbors list marks BFD also when the peer profile switches it on.
	d := &netData{PeerProfiles: []netPeerProfile{{Name: "SITE-B", netPeer: netPeer{BFD: true}}}}
	if !d.BFDOn(netNeighbor{Profile: "SITE-B"}) || d.BFDOn(netNeighbor{}) || !d.BFDOn(netNeighbor{netPeer: netPeer{BFD: true}}) {
		t.Error("the BFD mark of the Neighbors list does not follow the peer profile")
	}
}

// BFD is one field with its timers in it (D393): Off, On with the default
// timers, or On with a BFD profile. Before, it was a box in one place and,
// in another box of the page, the profile, which had a hint to hold the two
// together.
func TestBFDIsOneField(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	for what, path := range map[string]string{"a BGP neighbor": "/routing/bgp/neighbor?vr=VR-01&index=0", "an OSPF interface": "/routing/ospf/interface?vr=VR-01&index=0",
		"a BGP peer profile": "/routing-profiles/bgp-peer-profile?name=AWS"} {
		page := b.do("GET", path, nil, "").Body.String()
		for _, want := range []string{`<select id="bfd" name="bfd_choice" data-noseg>`, `<option value="off"`, `>On, with the default timers</option>`, `<option value="profile:FAST"`,
			`>On, with the BFD profile FAST</option>`} {
			if !strings.Contains(page, want) {
				t.Errorf("the page of %s lacks %q", what, want)
			}
		}
		for _, not := range []string{`type="checkbox" name="bfd"`, `name="o.bfd_profile"`} {
			if strings.Contains(page, not) {
				t.Errorf("the page of %s still has %q", what, not)
			}
		}
	}
	// The neighbor 169.254.1.2 has BFD on with no profile.
	if page := b.do("GET", "/routing/bgp/neighbor?vr=VR-01&index=0", nil, "").Body.String(); !strings.Contains(page, `<option value="on" selected>On, with the default timers</option>`) {
		t.Error("the field does not show BFD as it is set")
	}
	save := func(choice string) string {
		api.gone = ""
		b.do("POST", "/routing/bgp/neighbor", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"save"}, "index": {"0"}, "address": {"169.254.1.2"}, "remote_as": {"64512"},
			"enabled": {"1"}, "v4.activate": {"1"}, "bfd_choice": {choice}}, own)
		_, nb, _ := strings.Cut(api.gone, `"address":"169.254.1.2"`)
		nb, _, _ = strings.Cut(nb, `"address":"169.254.1.6"`)
		return nb
	}
	if nb := save("profile:FAST"); !strings.Contains(nb, `"bfd":true`) || !strings.Contains(nb, `"bfd_profile":"FAST"`) {
		t.Errorf("BFD with a profile sent: %s", nb)
	}
	if nb := save("on"); !strings.Contains(nb, `"bfd":true`) || strings.Contains(nb, "bfd_profile") {
		t.Errorf("BFD with the default timers sent: %s", nb)
	}
	if nb := save("off"); !strings.Contains(nb, `"bfd":false`) || strings.Contains(nb, "bfd_profile") {
		t.Errorf("BFD off sent: %s", nb)
	}
	// An OSPF interface the same.
	api.gone = ""
	b.do("POST", "/routing/ospf/interface", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"save"}, "new": {"1"}, "interface": {"LO-0001"}, "family_ipv4": {"1"}, "bfd_choice": {"profile:FAST"}}, own)
	if !strings.Contains(api.gone, `"interface":"LO-0001"`) || !strings.Contains(api.gone, `"bfd":true`) || !strings.Contains(api.gone, `"options":{"bfd_profile":"FAST"}`) {
		t.Errorf("an OSPF interface with a BFD profile sent:\n%s", api.gone)
	}
}
