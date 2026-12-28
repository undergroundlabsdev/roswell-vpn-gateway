// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"roswell-vpn-gateway/internal/pki"
)

// fakeAPI answers like the API server for one account.
type fakeAPI struct {
	watch        map[string]any    // the watchdog's report on the overview (D315)
	expiry       []map[string]any  // what expires, on the overview (D317)
	loaded       string            // the revision loaded into the candidate (D318)
	syslog       map[string]any    // remote syslog as saved (D319)
	backups      map[string]any    // the scheduled backups as saved (D320)
	askPassword  bool              // a revision or a text needs the account's password (D361)
	overBackup   map[string]any    // the last backup, on the overview (D320)
	warnings     []string          // what the overview warns of before a commit
	waiting      map[string]string // labels of the other member that wait for an interface
	vlanLabel    string            // the label the VLAN sub-interface carries
	forcePending bool
	role         string
	source       string // where the account of the session is from: "" the gateway's own (D280)
	conns        []map[string]any
	cluster      map[string]any
	members      []map[string]any
	editing      string
	legacyNAT    []map[string]any
	put          map[string]any
	gone         string
	goneBody     string // what the last request to a Tunnel Interface held
	newVR        string // set: the network is one Virtual Router of this name, with nothing in it
	sshProblem   string
	// The time servers as set, and those of an earlier setup in use (D372).
	timeServers, timeFromSetup []string
	noTime                     bool
	// The domain as set and as the system has it, and the names of the
	// web certificate chosen (D376).
	domain, nowDomain string
	noDomain          bool
	webNames          []string
	// The revision of the candidate, 0 for none: what a change asked with
	// (seen), and the one until which nobody else changed it.
	rev, seen, others int
	away              bool     // the API server does not answer
	pkiAsked          []string // every POST to /api/v1/pki, in order
	label, text       string
	pending           bool
	mfa               bool
	stage             map[string]string // token -> "code" | "enrol" | "in"
	calls             []string
	known             string // the address somebody logged in from lately (D364)
	// A commit on trial.
	trial                    bool
	confirmLeft              int
	trialSince, confirmSince int64
	nets                     []string
	problems                 []string
	mismatch                 bool
	// more answers a request before the rest, when it says so (D374).
	more func(method, path string, body any) (status int, answer any, ok bool)
	// otherMembers is what the routing of VR-01 has different on the
	// other member of a cluster (D393); nil: a gateway by itself.
	otherMembers []map[string]any
}

func (f *fakeAPI) Do(method, path, token string, body, out any) (int, error) {
	f.calls = append(f.calls, method+" "+path)
	if f.away {
		return 0, errors.New("no answer")
	}
	set := func(status int, v any) (int, error) {
		b, _ := json.Marshal(v)
		_ = json.Unmarshal(b, out)
		return status, nil
	}
	token, f.seen = SplitToken(token)
	if method == "PUT" && f.seen > 0 && f.seen < f.others {
		return set(409, map[string]any{"error": "changed", "message": "somebody else changed the configuration meanwhile (bob), so nothing was saved", "revision": f.rev})
	}
	if f.more != nil {
		if status, v, ok := f.more(method, path, body); ok {
			return set(status, v)
		}
	}
	m, _ := body.(map[string]string)
	if strings.HasPrefix(path, "/api/v1/vpn/") {
		if method == "DELETE" {
			f.gone = strings.TrimPrefix(path, "/api/v1/vpn/")
			return set(200, map[string]any{"saved": true, "problems": []string{}})
		}
		b, _ := json.Marshal(body)
		f.put = map[string]any{}
		_ = json.Unmarshal(b, &f.put)
		f.pending = true
		if f.put["peer_address"] == "bad" {
			return set(200, map[string]any{"saved": true, "problems": []string{"VPN Connection x: peer address is wrong"}})
		}
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	}
	switch path {
	case "/api/v1/pki":
		if method == "GET" {
			return set(200, map[string]any{"items": []map[string]any{
				{"kind": "ca", "name": "site-ca", "subject": "CN=Site CA", "not_after": "2036-01-01", "issued": 2, "certs": []map[string]any{
					{"serial": "2", "name": "gw1", "subject": "CN=gw1", "not_after": "2028-01-01"},
					{"serial": "1F", "name": "asa-hq", "subject": "CN=asa.example.net", "not_after": "2028-11-29", "signed": true}}},
				{"kind": "cert", "name": "gw1", "subject": "CN=gw1", "not_after": "2028-01-01", "names": []string{"192.0.2.1"}},
				{"kind": "cert", "name": "web-p256", "subject": "CN=web", "not_after": "2028-01-01", "names": []string{"172.30.10.111"}, "key_type": "ECDSA P-256",
					"web": []string{"roswell-gw1 (classical)"}, "web_warning": "the CA CN=Lab P-256 above it has an ECDSA P-256 key"},
				{"kind": "peer", "name": "branch", "subject": "CN=branch", "not_after": "2028-01-01", "names": []string{"branch.example.com"}},
				{"kind": "trusted", "name": "partner-ca", "subject": "CN=Partner CA", "not_after": "2030-01-01", "crl_until": "2027-02-02", "key_type": "ML-DSA-87"}}})
		}
		b, _ := json.Marshal(body)
		f.gone = string(b)
		f.pkiAsked = append(f.pkiAsked, f.gone)
		if strings.Contains(f.gone, "not PEM") {
			return set(400, map[string]string{"error": "refused", "message": "that is not a certificate in PEM form"})
		}
		return set(200, map[string]any{"ok": true, "pem": "-----BEGIN CERTIFICATE-----\nMIIB<x>\n-----END CERTIFICATE-----\n"})
	case "/api/v1/profiles":
		alg := func(name, label string, aead bool) map[string]any {
			return map[string]any{"name": name, "label": label, "note": "note <" + name + ">", "aead": aead}
		}
		return set(200, map[string]any{"pending": f.pending, "unsupported": []string{"mlkem768", "ecp256"},
			"ike": []map[string]any{
				{"name": "p1-own", "version": 2, "encryption": []string{"aes256", "aes256gcm16"}, "integrity": []string{"sha256"}, "dh": []string{"ecp256", "modp2048"},
					"additional_ke": []string{}, "lifetime": "8h", "fragmentation": true, "dpd": true, "dpd_interval": "10s", "dpd_timeout": "30s", "dpd_action": "restart", "used_by": []string{"site-b"}},
				{"name": "p1-builtin", "version": 0, "encryption": []string{"aes256gcm16"}, "integrity": []string{"sha384"}, "dh": []string{"ecp256"}, "additional_ke": []string{"mlkem768"},
					"lifetime": "8h", "builtin": true, "comment": "a <template>", "used_by": []string{}}},
			"ipsec": []map[string]any{
				{"name": "p2-own", "encryption": []string{"aes256gcm16"}, "integrity": []string{}, "pfs_dh": "ecp256", "additional_ke": []string{"mlkem768"}, "pq_required": true,
					"lifetime": "1h", "anti_replay": true, "replay_window": 128, "copy_df": true, "used_by": []string{}},
				{"name": "p2-builtin", "encryption": []string{"aes256"}, "integrity": []string{"sha256"}, "pfs_dh": "", "lifetime": "1h", "anti_replay": true, "replay_window": 128, "builtin": true, "used_by": []string{"site-b"}}},
			"algorithms": map[string]any{
				"encryption": []map[string]any{alg("aes256gcm16", "aes-256-gcm", true), alg("aes256", "aes-256-cbc", false), alg("aes128", "aes-128-cbc", false)},
				"integrity":  []map[string]any{alg("sha384", "sha384", false), alg("sha256", "sha256", false)},
				"dh":         []map[string]any{alg("modp2048", "group14", false), alg("ecp256", "group19", false), alg("ecp384", "group20", false)},
				"pq":         []map[string]any{alg("mlkem768", "ml-kem-768", false)}}})
	case "/api/v1/accounts":
		if f.role != "superuser" {
			return set(403, map[string]string{"error": "forbidden", "message": "the role admin may not do this"})
		}
		if method == "GET" {
			return set(200, map[string]any{"accounts": []map[string]any{{"name": "alice", "role": "superuser", "mfa": true, "ssh": true,
				"ssh_keys": []map[string]any{{"name": "laptop <1>", "kind": "Ed25519", "fingerprint": "SHA256:a96xwy/1mxC", "added": "2026-12-20T10:00:00Z"}}},
				{"name": "bob", "role": "operator", "locked": true,
					"refused": []map[string]any{{"address": "198.51.100.7", "until": "2026-12-20T10:15:00Z"}, {"address": "", "until": "2026-12-20T10:16:00Z"}}, "held_until": "2026-12-20T10:30:00Z"},
				{"name": "gf", "role": "superuser", "ssh": true, "ssh_keys": []any{}, "no_password": true}, {"name": "dora@lab.test", "role": "superuser", "source": "ldap", "ssh": false, "ssh_keys": []any{}}},
				"roles": []string{"superuser", "admin", "operator", "read-only", "auditor"}, "you": "alice", "ssh_problem": f.sshProblem})
		}
		b, _ := json.Marshal(body)
		f.gone = string(b)
		if m["action"] != "delete" && m["own_password"] != "right" {
			return set(403, map[string]string{"error": "password", "message": "type the password of your account again"})
		}
		return set(200, map[string]bool{"ok": true})
	case "/api/v1/accounts/keys":
		b, _ := json.Marshal(body)
		f.gone = string(b)
		switch {
		case m["action"] == "add" && m["password"] != "right":
			return set(403, map[string]string{"error": "password", "message": "the password of your account is not correct"})
		case m["action"] == "add" && !strings.HasPrefix(fmt.Sprint(m["key"]), "ssh-"):
			return set(400, map[string]string{"error": "refused", "message": "this is not a public key"})
		}
		return set(200, map[string]bool{"ok": true})
	case "/api/v1/password":
		if m["old"] != "right" {
			return set(401, map[string]string{"error": "refused", "message": "the current password is not correct"})
		}
		f.gone = "password " + m["new"]
		return set(200, map[string]bool{"ok": true})
	}
	if path == "/api/v1/network" {
		vr := "VR-01"
		if f.newVR != "" {
			// Only a Virtual Router that has nothing yet: no BGP, no OSPF.
			return set(200, map[string]any{"interfaces": []any{}, "virtual_routers": []map[string]any{{"name": f.newVR, "static_routes": []any{}}}})
		}
		return set(200, map[string]any{
			"interfaces": []map[string]any{{"label": "OUT-0001", "virtual_router": "", "addresses": []string{"192.0.2.1/24"}, "gateways": []string{"192.0.2.254"}}},
			"virtual_routers": []map[string]any{{"name": vr, "other_members": f.otherMembers, "static_routes": []map[string]any{{"destination": "10.9.0.0/16", "next_hop": "interface", "interface": "TUN-0001"}, {"destination": "10.8.0.0/16", "next_hop": "discard"}},
				"tunnel_nat": []map[string]any{{"name": "hide", "type": "port", "interface": "TUN-0001", "side": "local", "real": "10.50.0.0/16", "seen_as": "169.254.1.1", "vpn": "site-b"},
					{"name": "theirs", "type": "static", "interface": "TUN-0001", "side": "peer", "real": "10.1.0.0/24", "seen_as": "172.16.2.0/24", "vpn": "site-b"}},
				"nat": f.legacyNAT,
				"bgp": map[string]any{"enabled": true, "asn": 65001, "router_id": "10.255.0.1", "networks": []map[string]any{{"prefix": "10.201.20.0/24", "enabled": true}}, "redistribute": []string{"static"}, "redistribute_route_maps": map[string]string{"static": "TO-PEER"},
					"neighbors": []map[string]any{{"address": "169.254.1.2", "remote_as": 64512, "enabled": true, "bfd": true, "password": "********", "description": "AWS <1>", "ipv4": map[string]any{"activate": true, "route_map_in": "FROM-PEER"}},
						{"address": "169.254.1.6", "remote_as": 64513, "enabled": true, "peer_profile": "AWS", "ipv4": map[string]any{"activate": true}}}},
				"ospf": map[string]any{"enabled": true, "router_id": "", "redistribute": []string{"bgp"}, "areas": []map[string]any{{"area": "0.0.0.10", "type": "stub", "no_summary": true, "ranges": []string{}},
					{"area": "0", "ranges": []string{"10.1.0.0/16"}}}, "interfaces": []map[string]any{
					{"interface": "TUN-0001", "area": "0", "address_families": []string{"ipv4", "ipv6"}, "bfd": true, "key": "********"},
					{"interface": "IN-0001", "area": "0.0.0.10", "address_families": []string{"ipv4"}, "passive": true, "is_passive": true}}},
				"interfaces": []string{"IN-0001", "TUN-0001", "LO-0001"}}},
			"prefix_lists": []map[string]any{{"name": "BRANCH", "used_by": []string{"FROM-PEER"}, "entries": []map[string]any{
				{"action": "permit", "prefix": "10.2.0.0/16", "ge": 0, "le": 24}, {"action": "deny", "prefix": "10.3.3.0/24"}}}},
			"route_maps": []map[string]any{
				{"name": "FROM-PEER", "used_by": []string{"VR-01: routes received from 169.254.1.2"}, "rules": []map[string]any{
					{"action": "permit", "match_prefix_list": "BRANCH", "set_local_preference": 200, "set_metric": 0, "set_as_path_prepend": []int{}},
					{"action": "deny", "match_prefix_list": "", "set_metric": nil}}},
				{"name": "TO-PEER", "used_by": []string{}, "rules": []map[string]any{{"action": "permit", "set_as_path_prepend": []int{65001, 65001}}}},
				{"name": "BY-MARK", "used_by": []string{}, "rules": []map[string]any{
					{"action": "permit", "match_community": "65001:100", "match_origin_as": 64512, "set_communities": []string{"65001:200", "no-export"}},
					{"action": "deny", "match_prefix_list": "BRANCH", "match_through_as": 65009},
					{"action": "permit", "set_communities": []string{"65001:1"}, "replace_communities": true,
						"options": map[string]any{"as_path_list": "FROM-64512", "community_list": "GOLD", "community_exact": true, "set_weight": 200, "on_match": "next"}}}}},
			"as_path_lists": []map[string]any{{"name": "FROM-64512", "comment": "the provider", "used_by": []string{"BY-MARK"}, "entries": []map[string]any{{"action": "deny", "value": "_65010_"}, {"action": "permit", "value": "^64512_"}}}},
			"community_lists": []map[string]any{{"name": "GOLD", "kind": "standard", "used_by": []string{"BY-MARK"}, "entries": []map[string]any{{"action": "permit", "value": "65001:100 65001:200"}}},
				{"name": "BIG", "kind": "large", "regex": true, "used_by": []string{}, "entries": []map[string]any{{"action": "permit", "value": "^65001:.*"}}}},
			"loopbacks": []map[string]any{},
			"bgp_peer_profiles": []map[string]any{{"name": "AWS", "comment": "both tunnels", "remote_as": 64512, "enabled": true, "password": "********", "ipv4": map[string]any{"activate": true, "max_prefix": 100},
				"used_by": []string{"VR-01: BGP neighbor 169.254.1.6"}}},
			"bfd_profiles": []map[string]any{{"name": "FAST", "comment": "", "options": map[string]any{"detect_multiplier": 3, "receive_interval": 100}, "used_by": []string{"BGP peer profile AWS"}},
				{"name": "Palo-Alto", "comment": "1000 ms x 3: the default profile of Palo Alto PAN-OS", "builtin": true, "options": map[string]any{"detect_multiplier": 3, "receive_interval": 1000, "transmit_interval": 1000}, "used_by": []string{}}},
			"assigned_labels": []string{"IN-0001", "OUT-0001"}, "pending": f.pending})
	}
	if path == "/api/v1/ospf-status?vr=VR-01" {
		return set(200, map[string]any{"virtual_router": "VR-01", "running": true,
			"instances": []map[string]any{{"version": 2, "router_id": "10.201.20.1", "spf_ago": "02:19:19", "asbr": true, "external_lsas": 3}},
			"areas":     []map[string]any{{"version": 2, "area": "0.0.0.0", "kind": "backbone", "interfaces": 2, "full_neighbors": 1, "lsas": 2, "spf_runs": 5}},
			"neighbors": []map[string]any{{"version": 2, "router_id": "10.203.10.1", "address": "169.254.1.2", "interface": "TUN-0001", "area": "0.0.0.0", "state": "up", "detail": "Full", "role": "DROther", "priority": 1,
				"dead_in": 17, "since": "02:19:24", "changes": 5, "bfd": "up, 3 × 300 ms"}, {"version": 3, "router_id": "10.203.10.9", "interface": "TUN-0001", "state": "connecting", "detail": "ExStart"}},
			"interfaces": []map[string]any{{"version": 2, "name": "TUN-0001", "area": "0.0.0.0", "address": "169.254.1.1/30", "up": true, "state": "Point-To-Point", "network": "point-to-point", "cost": 1, "priority": 10,
				"hello": 5, "dead": 20, "neighbors": 1, "adjacent": 1}, {"version": 2, "name": "LO-0001", "area": "0.0.0.0", "up": true, "state": "DR", "network": "broadcast", "passive": true, "hello": 10, "dead": 40}},
			"routes": []map[string]any{{"version": 2, "destination": "10.203.10.0/24", "kind": "external type 2", "cost": 20, "next_hop": "169.254.1.2", "interface": "TUN-0001"},
				{"version": 2, "destination": "169.254.1.0/30", "kind": "intra-area", "cost": 1, "area": "0.0.0.0", "next_hop": "directly connected", "interface": "TUN-0001"}},
			"lsas": []map[string]any{{"version": 2, "scope": "0.0.0.0", "kind": "Router", "id": "10.201.20.1", "adv_router": "10.201.20.1", "age": 1456, "sequence": "8000000b", "detail": "3 links"},
				{"version": 2, "scope": "AS", "kind": "AS External", "id": "10.203.10.0", "adv_router": "10.203.10.1", "age": 1488, "sequence": "80000005", "detail": "10.203.10.0/24 E2"}}})
	}
	// The history (D318), and remote syslog (D319).
	switch {
	case path == "/api/v1/backups" && method == "GET":
		b := map[string]any{"enabled": false, "server": "", "user": "", "directory": "", "host_key": "", "schedule": "daily", "time": "02:00", "passphrase": ""}
		for k, v := range f.backups {
			b[k] = v
		}
		if b["passphrase"] != "" {
			b["passphrase"] = "********"
		}
		return set(200, map[string]any{"backups": b, "running": false, "weekdays": []string{"sunday", "monday"}, "public_key": "ssh-ed25519 AAAAgw roswell@gw1",
			"last": map[string]any{"error": "Permission denied (publickey).", "attempt": "2026-11-30T02:30:00Z"}, "other": "roswell-gw2", "other_key": "ssh-ed25519 AAAAgw2 roswell@gw2"})
	case path == "/api/v1/backups":
		b, _ := json.Marshal(body)
		f.backups = map[string]any{}
		_ = json.Unmarshal(b, &f.backups)
		f.pending = true
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	case strings.HasPrefix(path, "/api/v1/backups/"):
		b, _ := json.Marshal(body)
		f.gone = method + " " + path + " " + string(b)
		switch strings.TrimPrefix(path, "/api/v1/backups/") {
		case "scan":
			return set(200, map[string]any{"ok": true, "host_keys": []map[string]any{{"line": "ssh-ed25519 AAAAhost", "fingerprint": "SHA256:abcdef"}}})
		case "test":
			return set(200, map[string]any{"ok": false, "message": "the server answered: Permission denied (publickey)."})
		}
		return set(200, map[string]any{"ok": true})
	case path == "/api/v1/web-certificates" && method == "GET":
		names := []string{"172.30.10.111"}
		if f.webNames != nil {
			names = f.webNames
		}
		return set(200, map[string]any{"gateway": "roswell-gw1", "classical": "web-p256", "mldsa": "", "running": map[string]string{},
			"certificates": []map[string]any{
				{"name": "web-p256", "subject": "CN=gw1", "key_type": "ECDSA P-256", "not_after": "2028-01-01", "names": names,
					"warning": "the CA CN=Lab P-256 above it has an ECDSA P-256 key: Chrome and Edge plan to stop trusting CA keys on ECDSA P-256 from 2027-03-15"},
				{"name": "web-pq", "subject": "CN=gw1", "key_type": "ML-DSA-87", "not_after": "2028-01-01", "names": []string{"172.30.10.111"}, "mldsa": true}}})
	case path == "/api/v1/web-certificates":
		b, _ := json.Marshal(body)
		f.gone = method + " " + path + " " + string(b)
		f.pending = true
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	case path == "/api/v1/syslog" && method == "GET":
		out := map[string]any{"enabled": false, "servers": []any{}, "running": false, "trusted_cas": []string{"lab-ca", "cp-ca"}}
		for k, v := range f.syslog {
			out[k] = v
		}
		return set(200, out)
	case path == "/api/v1/syslog":
		b, _ := json.Marshal(body)
		_ = json.Unmarshal(b, &f.syslog)
		f.pending = true
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	case path == "/api/v1/config/revisions":
		return set(200, map[string]any{"running": map[string]any{"number": 7, "since": "2026-11-30T11:00:00Z", "by": "bob"},
			"history": []map[string]any{{"id": "20261130T110000.000000000Z", "number": 6, "since": "2026-11-30T10:00:00Z", "until": "2026-11-30T11:00:00Z", "by": "alice"}}})
	case strings.HasPrefix(path, "/api/v1/config/revision?"):
		return set(200, map[string]any{"text": "schema_version: 1\nvirtual_routers:\n- name: VR-02\n"})
	case path == "/api/v1/config/load-revision":
		m, _ := body.(map[string]string)
		if f.askPassword && m["password"] != "my password" {
			return set(403, map[string]any{"error": "password", "message": "type the password of your account again"})
		}
		f.loaded, f.pending, f.text = m["id"], true, "schema_version: 1\nvirtual_routers:\n- name: VR-02\n"
		return set(200, map[string]any{"ok": true})
	}
	if strings.HasPrefix(path, "/api/v1/bundle/") {
		m, _ := body.(map[string]any)
		data, _ := m["data"].([]byte)
		f.gone = fmt.Sprintf("%s %s password=%v passphrase=%v data=%q", method, path, m["password"], m["passphrase"], data)
		switch {
		case m["password"] != "right":
			return set(403, map[string]string{"error": "password", "message": "the password of your account is not correct"})
		case strings.HasSuffix(path, "/export"):
			return set(200, map[string]any{"hostname": "gw 1/x", "data": []byte("sealed bytes"), "report": []string{"Gateway bundle of gw1."}})
		case strings.HasSuffix(path, "/import"):
			return set(409, map[string]any{"error": "refused", "message": "this gateway is a member of a cluster", "report": []string{}})
		}
		return set(200, map[string]any{"report": []string{"Gateway bundle of gw1 (uuid-1), made today.", "It is a bundle of this gateway."}})
	}
	if tool, ok := strings.CutPrefix(path, "/api/v1/troubleshooting/"); ok {
		b, _ := json.Marshal(body)
		if tool != "choices" && tool != "capture-last" {
			f.gone = method + " " + path + " " + string(b)
		}
		capture := map[string]any{"interface": "TUN-0001", "device": "TUN-0001", "filter": "icmp", "when": "2026-11-16T17:38:33-05:00", "bytes": 424,
			"said": "4 packets captured", "text": "17:38:33 IP 169.254.9.1 > 10.214.0.1: ICMP echo request", "more": true}
		switch tool {
		case "choices":
			return set(200, map[string]any{"result": map[string]any{"instances": []string{"Management", "VR-01", "OUT-0001"}, "vpns": []string{"site-b"},
				"interfaces": []map[string]any{{"label": "IN-0001", "device": "enX2", "instance": "VR-01"}, {"label": "TUN-0001", "device": "TUN-0001", "instance": "VR-01"}}}})
		case "ping", "traceroute":
			if m, _ := body.(map[string]any); m["target"] == "bad" {
				return set(409, map[string]any{"error": "refused", "message": "The destination must be an IPv4 or IPv6 address"})
			}
			return set(200, map[string]any{"result": map[string]any{"command": tool + " -n 10.214.0.1", "output": "64 bytes from <10.214.0.1>"}})
		case "neighbors":
			return set(200, map[string]any{"result": map[string]any{"neighbors": []map[string]any{
				{"address": "10.201.20.9", "mac": "02:00:00:00:00:99", "state": "reachable", "device": "enX2", "label": "IN-0001", "instance": "VR-01"},
				{"address": "192.0.2.254", "state": "failed", "device": "enX1", "label": "OUT-0001", "instance": "OUT-0001"},
				{"address": "fe80::1", "ipv6": true, "mac": "02:00:00:00:00:aa", "state": "stale", "device": "enX0", "label": "Mgmt", "instance": "Management"}}}})
		case "counters":
			return set(200, map[string]any{"result": map[string]any{"counters": []map[string]any{
				{"label": "OUT-0001", "device": "enX1", "instance": "OUT-0001", "state": "UP", "mtu": 1500, "rx_packets": 1716554, "rx_bytes": 228364428, "rx_errors": 3, "tx_packets": 6}}}})
		case "route":
			if m, _ := body.(map[string]any); m["target"] == "8.8.8.8" {
				return set(200, map[string]any{"result": map[string]any{"output": "Network is unreachable", "route": map[string]any{"instance": "VR-01", "destination": "8.8.8.8"}}})
			}
			return set(200, map[string]any{"result": map[string]any{"route": map[string]any{"instance": "VR-01", "destination": "10.214.0.1", "gateway": "169.254.9.2", "device": "TUN-0001", "label": "TUN-0001", "source": "169.254.9.1"}}})
		case "ike-log":
			return set(200, map[string]any{"result": map[string]any{"command": "the IKE daemon of OUT-0001", "output": "charon: 07[NET] received packet: from 192.0.2.3[500]"}})
		case "audit-log", "system-log":
			b, _ := json.Marshal(body)
			f.gone = method + " " + path + " " + string(b)
			return set(200, map[string]any{"result": map[string]any{"command": "the audit record", "output": "2026-11-30T03:31:09+00:00  alice: commit: <done>"}})
		case "capture", "capture-last":
			if tool == "capture-last" && f.label == "no capture" {
				return set(200, map[string]any{"result": map[string]any{}})
			}
			return set(200, map[string]any{"result": map[string]any{"capture": capture}})
		case "capture-file":
			return set(200, map[string]any{"result": map[string]any{"capture": capture}, "file": []byte("PCAPDATA")})
		case "capture-delete":
			return set(200, map[string]any{"result": map[string]any{}})
		}
		return set(404, map[string]any{"error": "not_found", "message": "no such tool"})
	}
	if path == "/api/v1/snmp" && method == "GET" {
		return set(200, map[string]any{"enabled": true, "contact": "noc@example.com", "location": "Rack 4", "managers": []string{"172.30.10.5"},
			"users": []map[string]any{{"name": "nms", "comment": "the NMS", "auth": "sha512", "privacy": "aes256", "auth_password": "********", "privacy_password": "********"}}})
	}
	if strings.HasPrefix(path, "/api/v1/snmp") {
		b, _ := json.Marshal(body)
		f.gone = method + " " + path + " " + string(b)
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	}
	if path == "/api/v1/mismatch" {
		if method == "POST" {
			b, _ := json.Marshal(body)
			f.gone = method + " " + path + " " + string(b)
			f.mismatch = false
			return set(200, map[string]any{"report": []string{"This gateway now has the values that gateway old-1 had before."}})
		}
		gws := []map[string]any{}
		if f.mismatch {
			gws = append(gws, map[string]any{"uuid": "old-1", "name": "gw-old", "hostname": "gw-old", "management": []string{"10.0.0.11/24"}, "interfaces": []string{"OUT-0001: 192.0.2.11/24"},
				"tunnel_interfaces": []string{"TUN-0001: 169.254.1.1/30"}, "virtual_routers": []string{"VR-01: BGP AS 65001 with 1 neighbors"}, "vpn_connections": []string{"site-b from 192.0.2.11 (OUT-0001)"}})
		}
		return set(200, map[string]any{"mismatch": f.mismatch, "uuid": "new-9", "hostname": "gw-new", "gateways": gws})
	}
	if path == "/api/v1/bgp-clear" {
		b, _ := json.Marshal(body)
		f.gone = method + " " + path + " " + string(b)
		return set(200, map[string]bool{"done": true})
	}
	if strings.HasPrefix(path, "/api/v1/vlans/") {
		f.gone = method + " " + path
		return set(200, map[string]bool{"ok": true})
	}
	for _, pre := range []string{"/api/v1/addresses/", "/api/v1/tags/", "/api/v1/interfaces/", "/api/v1/virtual-routers/", "/api/v1/loopbacks/", "/api/v1/prefix-lists/", "/api/v1/route-maps/", "/api/v1/as-path-lists/", "/api/v1/community-lists/", "/api/v1/bgp-peer-profiles/", "/api/v1/bfd-profiles/", "/api/v1/ike-profiles/", "/api/v1/ipsec-profiles/"} {
		if strings.HasPrefix(path, pre) {
			b, _ := json.Marshal(body)
			f.gone = method + " " + path + " " + string(b)
			if strings.Contains(path, "IN-0009") {
				return set(200, map[string]any{"saved": true, "problems": []string{"interface IN-0009: Virtual Router \"\" does not exist"}})
			}
			if pre == "/api/v1/addresses/" && method == "DELETE" && f.problems != nil {
				return set(200, map[string]any{"saved": true, "problems": f.problems})
			}
			return set(200, map[string]any{"saved": true, "problems": []string{}})
		}
	}
	if strings.HasPrefix(path, "/api/v1/tunnel-interfaces/") {
		f.gone = method + " " + strings.TrimPrefix(path, "/api/v1/tunnel-interfaces/")
		sent, _ := json.Marshal(body)
		f.goneBody = string(sent)
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	}
	switch path {
	case "/api/v1/login":
		l := body.(map[string]any)
		if l["crowded"] == true && l["from"] != f.known {
			return set(429, map[string]string{"error": "too_many", "message": "too many logins came from that network"})
		}
		if l["name"] != "alice" || l["password"] != "right" {
			return set(401, map[string]string{"error": "login_failed", "message": "the name, password or code is not correct"})
		}
		if f.mfa {
			f.stage["t1"] = "code"
			return set(200, map[string]string{"token": "t1", "next": "code"})
		}
		f.stage["t1"] = "enrol"
		return set(200, map[string]string{"token": "t1", "next": "enrol", "secret": "ABCDEFGHIJKLMNOP",
			"uri": "otpauth://totp/Roswell%20VPN%20Gateway:alice?secret=ABCDEFGHIJKLMNOP&issuer=Roswell+VPN+Gateway"})
	case "/api/v1/login/code", "/api/v1/login/enrol":
		want := map[string]string{"/api/v1/login/code": "code", "/api/v1/login/enrol": "enrol"}[path]
		if f.stage[token] != want {
			return set(401, map[string]string{"error": "login_failed", "message": "log in first"})
		}
		if m["code"] != "123456" {
			code := "login_failed"
			if want == "enrol" {
				code = "code_wrong"
			}
			return set(401, map[string]string{"error": code, "message": "the code is not correct"})
		}
		f.stage[token] = "in"
		return set(200, map[string]string{"token": token, "name": "alice", "role": "superuser"})
	case "/api/v1/session":
		if f.stage[token] != "in" {
			return set(401, map[string]string{"error": "not_logged_in"})
		}
		role := f.role
		if role == "" {
			role = "superuser"
		}
		return set(200, map[string]string{"name": "alice", "role": role, "source": f.source})
	case "/api/v1/authentication/tacacs":
		if method == "PUT" {
			sent, _ := json.Marshal(body)
			f.gone = "PUT tacacs " + string(sent)
			return set(200, map[string]any{"saved": true, "problems": []string{}})
		}
		return set(200, map[string]any{"tacacs": map[string]any{"enabled": true, "servers": []string{"172.30.10.113"}, "secret": "********", "service": "shell",
			"role_attribute": "priv-lvl", "second_factor": true, "accounting": true, "roles": []map[string]string{{"value": "15", "role": "superuser"}, {"value": "7", "role": "operator"}}},
			"roles": []string{"superuser", "operator"}})
	case "/api/v1/authentication/tacacs/test":
		return set(200, map[string]any{"ok": true, "server": "172.30.10.113:49", "authorized": true, "attributes": []string{"priv-lvl=15", "roswell-group=vpn-admins"}, "role": "superuser"})
	case "/api/v1/system/interfaces":
		sent, _ := json.Marshal(body)
		f.gone = "PUT /api/v1/system/interfaces " + string(sent)
		return set(200, map[string]any{"ok": true, "changed": 1})
	case "/api/v1/system":
		if method == "PUT" {
			sent, _ := json.Marshal(body)
			f.gone = "PUT /api/v1/system " + string(sent)
			return set(200, map[string]any{"saved": true, "problems": f.problems})
		}
		ts := f.timeServers
		if ts == nil {
			ts = []string{}
		}
		return set(200, map[string]any{"configured": map[string]any{"hostname": "", "addresses": []string{}, "gateways": []string{}, "static_routes": []any{}, "dns_servers": []string{}, "dns_search": []string{},
			"time_servers": ts, "no_time_servers": f.noTime, "domain": f.domain, "no_domain": f.noDomain,
			"ports": []map[string]any{{"label": "Mgmt-02", "addresses": []string{"10.31.5.12/24"}}}},
			"interfaces": []map[string]any{
				{"device": "enX0", "mac": "02:00:00:00:00:01", "link": true, "label": "Mgmt", "instance": "default", "addresses": []string{"172.30.10.111/24"}, "primary": true, "management": true},
				{"device": "enX1", "mac": "02:00:00:00:00:02", "link": true, "label": "OUT-0001", "instance": "VR-OUT-0001", "addresses": []string{"192.0.2.1/24"}},
				{"device": "enX8", "mac": "02:00:00:00:00:09", "link": true, "label": "Mgmt-02", "instance": "default", "addresses": []string{"10.31.5.12/24"}, "management": true},
				{"device": "enX9", "mac": "02:00:00:00:00:0a", "label": "", "instance": "VR-HOLD", "addresses": []string{}, "free": true}},
			"set": false, "gateway": "gw1", "other": false, "clustered": f.cluster["mode"] == "clustered",
			"now": map[string]any{"hostname": "gw1", "device": "enX0", "addresses": []string{"172.30.10.111/24"}, "gateways": []string{"172.30.10.1"},
				"routes": []map[string]any{{"destination": "10.99.0.0/16", "gateway": "172.30.10.9"}}, "dns": []string{"172.31.10.31"}, "search": []string{"lab.example"},
				"time_known": true, "time_follows": "192.0.2.123", "time_sources": 1, "time_from_setup": f.timeFromSetup, "domain": f.nowDomain, "time_zone": "America/New_York"},
			"time_zones": []string{"UTC", "America/New_York", "Europe/Berlin"}})
	case "/api/v1/status":
		return set(200, map[string]any{"pending": true,
			"tunnels": []map[string]any{{"name": "site-b", "state": "up", "peer": "192.0.2.3", "outside": "OUT-0001", "tunnel_interface": "TUN-0001",
				"ike": "IKEv2", "since": "12 minutes", "bytes_in": 1536, "bytes_out": 0, "parts": 1, "parts_up": 1},
				{"name": "<b>odd</b>", "state": "down", "peer": "192.0.2.4", "parts": 1}},
			"bgp": []map[string]any{{"virtual_router": "VR-01", "address": "169.254.1.2", "remote_as": 64512, "state": "up", "since": "00:12:01", "received": 3, "sent": 2, "description": "AWS <1>"},
				{"virtual_router": "VR-02", "address": "169.254.9.9", "remote_as": 64999, "state": "connecting", "detail": "Active"}},
			"ospf": []map[string]any{{"virtual_router": "VR-01", "interface": "TUN-0001", "family": "IPv4", "neighbor": "10.203.10.1", "state": "up", "detail": "Full", "since": "57.849s"},
				{"virtual_router": "VR-01", "interface": "TUN-0001", "family": "IPv6", "neighbor": "10.203.10.1", "state": "connecting", "detail": "ExStart"}},
			"bfd": []map[string]any{{"virtual_router": "VR-01", "peer": "169.254.1.2", "local": "169.254.1.1", "interface": "TUN-0001", "state": "up", "since": "00:13:18", "for": []string{"BGP", "OSPF"}},
				{"virtual_router": "VR-01", "peer": "fe80::2", "interface": "TUN-0001", "state": "down", "detail": "init", "for": []string{}}},
			"port_list": []map[string]any{{"device": "enX0", "link": true, "label": "Mgmt", "instance": "default"}, {"device": "enX1", "instance": "VR-HOLD"}},
			// The other member's status, when the session has chosen it.
			"remote": f.editing == "uuid-2", "gateway": "gw<2>", "age": 7})
	case "/api/v1/bgp-routes?vr=VR-01&neighbor=169.254.1.2":
		return set(200, map[string]any{"virtual_router": "VR-01", "neighbor": "169.254.1.2", "route_map_in": "FROM-PEER", "route_map_out": "", "refused": 1, "refused_known": true,
			"received": []map[string]any{
				{"prefix": "10.203.10.0/24", "next_hop": "169.254.1.2", "as_path": "64512", "local_pref": 250, "metric": 0, "accepted": true, "best": true},
				{"prefix": "10.203.20.0/24", "next_hop": "169.254.1.2", "as_path": "64512 65009", "local_pref": 250, "metric": -1, "accepted": true},
				{"prefix": "10.203.99.0/24", "next_hop": "169.254.1.2", "as_path": "64512", "local_pref": -1, "metric": 5},
				{"prefix": "10.201.20.0/24", "next_hop": "169.254.1.2", "as_path": "64512 65001", "local_pref": -1, "metric": -1, "loop": true}},
			"sent": []map[string]any{{"prefix": "10.201.20.0/24", "as_path": "", "local_pref": -1, "metric": 77}, {"prefix": "10.9.0.0/16", "as_path": "64999", "local_pref": -1, "metric": -1}}})
	case "/api/v1/bgp-status?vr=VR-01", "/api/v1/bgp-status?vr=VR-01&neighbor=169.254.1.2":
		st := map[string]any{"virtual_router": "VR-01", "running": true, "local_as": 65001, "router_id": "10.201.20.1",
			"peers": []map[string]any{
				{"address": "169.254.1.2", "description": "site B", "profile": "SITE-B", "remote_as": 64512, "state": "up", "detail": "Established", "since": "00:13:18", "received": 2, "sent": 2, "msg_received": 40, "msg_sent": 41, "bfd": true},
				{"address": "169.254.2.2", "remote_as": 64512, "state": "connecting", "detail": "Active", "since": "00:01:02", "msg_received": 3, "msg_sent": 4}},
			"routes": []map[string]any{
				{"family": "ipv4", "prefix": "10.201.20.0/24", "next_hop": "0.0.0.0", "as_path": "", "origin": "IGP", "local_pref": -1, "metric": 0, "weight": 32768, "valid": true, "best": true, "reason": "First path received"},
				{"family": "ipv4", "prefix": "10.203.10.0/24", "next_hop": "169.254.1.2", "from": "169.254.1.2", "as_path": "64512", "origin": "IGP", "local_pref": 250, "metric": 0, "valid": true, "best": true, "reason": "Local Pref"},
				{"family": "ipv4", "prefix": "10.203.10.0/24", "next_hop": "169.254.2.2", "from": "169.254.2.2", "as_path": "64512", "origin": "IGP", "local_pref": -1, "metric": -1, "valid": true},
				{"family": "ipv6", "prefix": "fd00:203:10::/64", "next_hop": "fd00:ffff:1::2", "from": "fd00:ffff:1::2", "as_path": "64512", "origin": "IGP", "local_pref": -1, "metric": -1, "valid": true, "best": true}}}
		if strings.Contains(path, "neighbor=") {
			st["peer"] = map[string]any{"address": "169.254.1.2", "found": true, "state": "up", "detail": "Established", "since": "00:13:18", "remote_as": 64512, "local_as": 65001, "external": true,
				"remote_router_id": "10.203.10.1", "hostname": "site-b", "profile": "SITE-B", "local_address": "169.254.1.1:179", "remote_address": "169.254.1.2:32938", "hold_time": 30, "keepalive": 10,
				"established": 4, "dropped": 3, "last_reset": "Peer closed the session", "last_reset_ago": "00:07:25", "bfd": "up, 3 × 300 ms", "gr_local": "Helper", "gr_remote": "Helper",
				"capabilities": []string{"4byte as: advertised and received", "route refresh: advertised and received"},
				"messages":     []map[string]any{{"kind": "Update", "sent": 6, "received": 7}, {"kind": "Total", "sent": 120, "received": 119}},
				"families":     []map[string]any{{"family": "IPv4 Unicast", "accepted": 2, "sent": 2}},
				"prefix_stats": []map[string]any{{"what": "Filtered by inbound policy", "n": 1}, {"what": "Dropped: AS path loop", "n": 1}}}
			st["peer_routes"] = map[string]any{"virtual_router": "VR-01", "neighbor": "169.254.1.2", "route_map_in": "FROM-PEER", "route_map_out": "", "refused": 1, "refused_known": true,
				"received": []map[string]any{
					{"prefix": "10.203.10.0/24", "next_hop": "169.254.1.2", "as_path": "64512", "local_pref": 250, "metric": 0, "accepted": true, "best": true},
					{"prefix": "10.203.20.0/24", "next_hop": "169.254.1.2", "as_path": "64512 65009", "local_pref": 250, "metric": -1, "accepted": true},
					{"prefix": "10.203.99.0/24", "next_hop": "169.254.1.2", "as_path": "64512", "local_pref": -1, "metric": 5},
					{"prefix": "10.201.20.0/24", "next_hop": "169.254.1.2", "as_path": "64512 65001", "local_pref": -1, "metric": -1, "loop": true}},
				"sent": []map[string]any{{"prefix": "10.201.20.0/24", "as_path": "", "local_pref": -1, "metric": 77}, {"prefix": "10.9.0.0/16", "as_path": "64999", "local_pref": -1, "metric": -1}},
				// the routing daemon's own filtered-routes and prefix-counts (D255)
				"filtered": []map[string]any{{"prefix": "10.203.77.0/24", "next_hop": "169.254.1.2", "as_path": "64512", "local_pref": -1, "metric": 5}},
				"counts":   []map[string]any{{"family": "ipv4", "what": "Adj-in", "n": 4}, {"family": "ipv4", "what": "Valid", "n": 2}}}
		}
		return set(200, st)
	case "/api/v1/bgp-detail?vr=VR-01":
		return set(200, map[string]any{"virtual_router": "VR-01", "running": true, "default_local_pref": 100, "routes": []map[string]any{
			{"family": "ipv4", "prefix": "10.203.10.0/24", "paths": 1, "as_path": "65003", "next_hops": []string{"169.254.1.2"}, "from": "169.254.1.2", "peer_router_id": "10.203.10.1", "peer_type": "external",
				"origin": "IGP", "metric": 0, "local_pref": 150, "weight": 200, "valid": true, "best": true, "reason": "First path received", "large_community": "65001:1:1"},
			{"family": "ipv4", "prefix": "10.214.0.0/24", "paths": 1, "as_path": "65009", "next_hops": []string{"169.254.9.2"}, "from": "169.254.9.2", "origin": "IGP",
				"metric": 0, "metric_default": true, "local_pref": 100, "local_pref_default": true, "weight": 0, "weight_default": true, "valid": true, "best": true, "reason": "First path received"}}})
	case "/api/v1/bgp-status?vr=VR-01&neighbor=169.254.1.6":
		return set(404, map[string]string{"error": "not_found", "message": "169.254.1.6 is not a BGP neighbor of VR-01"})
	case "/api/v1/bgp-routes?vr=VR-01&neighbor=169.254.1.6":
		return set(404, map[string]string{"error": "not_found", "message": "169.254.1.6 is not a BGP neighbor of VR-01"})
	case "/api/v1/cluster":
		if method == "POST" {
			b, _ := json.Marshal(body)
			f.gone = "POST /api/v1/cluster " + string(b)
			if strings.Contains(f.gone, "192.0.2.1") {
				return set(409, map[string]string{"error": "refused", "message": "192.0.2.1 is not a different address in the management network of this gateway"})
			}
			return set(200, map[string]bool{"ok": true})
		}
		return set(200, f.cluster)
	case "/api/v1/routes":
		hop := func(gw, ifc string, discard bool) []map[string]any {
			return []map[string]any{{"gateway": gw, "interface": ifc, "discard": discard}}
		}
		return set(200, map[string]any{"more": 7, "routes": []map[string]any{
			{"instance": "VR-01", "destination": "10.201.20.0/24", "origin": "connected", "next_hops": hop("", "IN-0001", false), "used": true, "age": "01:00:00"},
			{"instance": "VR-01", "destination": "10.203.0.0/16", "origin": "static", "next_hops": hop("", "", true), "distance": 10, "used": true},
			{"instance": "VR-01", "destination": "10.203.10.0/24", "origin": "bgp", "next_hops": hop("169.254.1.2", "TUN-0001", false), "distance": 20, "metric": 77, "used": true, "age": "00:13:17"},
			{"instance": "VR-01", "destination": "10.203.10.0/24", "origin": "ospf", "next_hops": hop("169.254.1.2", "TUN-0001", false), "distance": 110, "metric": 20},
			{"instance": "OUT-0001", "destination": "0.0.0.0/0", "origin": "static", "next_hops": hop("192.0.2.254", "OUT-0001", false), "distance": 1, "used": true}}})
	case "/api/v1/overview":
		return set(200, map[string]any{"Pending": f.pending || f.forcePending, "Hostname": "gw-test", "Labels": 0, "candidate_revision": f.rev, "mismatch": f.mismatch,
			"warnings": f.warnings, "confirm_seconds": f.confirmLeft, "confirm_until": "14:30:00", "members": f.members, "editing": f.editing, "watch": f.watch, "expiry": f.expiry, "backup": f.overBackup})
	case "/api/v1/session/gateway":
		f.editing = m["uuid"]
		return set(200, map[string]string{"editing": f.editing})
	case "/api/v1/ports":
		return set(200, map[string]any{"waiting": f.waiting, "ports": []map[string]any{
			{"device": "enX0", "mac": "02:00:00:00:00:00", "link": true, "label": "Mgmt", "instance": "default", "addresses": []string{"10.0.0.1/24"}},
			{"device": "enX1", "mac": "02:00:00:00:00:01", "link": true, "label": f.label, "instance": "VR-HOLD"},
			{"device": "enX1.2011", "mac": "02:00:00:00:00:01", "link": true, "label": f.vlanLabel, "instance": "VR-HOLD", "parent": "enX1", "vlan": 2011}}})
	case "/api/v1/vlans":
		sent, _ := json.Marshal(body)
		f.gone = "POST /api/v1/vlans " + string(sent)
		if strings.Contains(string(sent), `"enX9"`) {
			return set(400, map[string]string{"error": "refused", "message": "no Ethernet interface named enX9"})
		}
		return set(200, map[string]any{"ok": true, "device": "enX1.2011"})
	case "/api/v1/labels":
		if f.stage[token] != "in" {
			return set(401, map[string]string{"error": "not_logged_in"})
		}
		if m["label"] == "BAD" {
			return set(400, map[string]string{"error": "refused", "message": "not a label that can be assigned"})
		}
		f.label = m["label"]
		if m["device"] == "" {
			f.label = ""
		}
		return set(200, map[string]bool{"ok": true})
	case "/api/v1/config/candidate":
		if method == "GET" {
			return set(200, map[string]any{"text": f.text, "pending": f.pending, "revision": f.rev})
		}
		if strings.Contains(m["text"], "oops") {
			return set(200, map[string]any{"saved": false, "problems": []string{"the configuration cannot be read"}})
		}
		f.text, f.pending = m["text"], true
		if strings.Contains(m["text"], "invalid") {
			return set(200, map[string]any{"saved": true, "problems": []string{"interface OUT-0009: wrong"}})
		}
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	case "/api/v1/config/commit":
		f.pending = false
		if f.trial {
			f.confirmLeft = 300
			return set(200, map[string]any{"ok": true, "report": []string{"CONFIRM"}, "confirm_seconds": 300})
		}
		return set(200, map[string]any{"ok": true, "report": []string{"interface OUT-0001 is enX1 in VR-OUT-0001"}})
	case "/api/v1/config/confirm":
		b, _ := json.Marshal(body)
		var in struct {
			ConnSince int64 `json:"conn_since"`
		}
		_ = json.Unmarshal(b, &in)
		f.confirmSince = in.ConnSince
		if in.ConnSince <= f.trialSince {
			return set(200, map[string]any{"ok": false, "message": "this connection was open before the commit"})
		}
		f.confirmLeft = 0
		return set(200, map[string]any{"ok": true})
	case "/api/v1/filter":
		return set(200, map[string]any{"admin_networks": f.nets, "running_admin_networks": []string{},
			"chains": []map[string]any{{"name": "management", "title": "Management interface", "rules": []map[string]any{
				{"text": "tcp dport { 22, 443 } accept", "what": "Web interface and SSH, from <any> address", "counted": true, "packets": 1234567, "bytes": 2048},
				{"text": `iifname "lo" accept`}}}}})
	case "/api/v1/management":
		b, _ := json.Marshal(body)
		var in struct {
			AdminNetworks []string `json:"admin_networks"`
		}
		_ = json.Unmarshal(b, &in)
		for _, n := range in.AdminNetworks {
			if n == "bad" {
				return set(200, map[string]any{"saved": true, "problems": []string{"management: admin network \"bad\" is not a network"}})
			}
		}
		f.nets, f.pending = in.AdminNetworks, true
		return set(200, map[string]any{"saved": true, "problems": []string{}})
	case "/api/v1/config/discard":
		f.text, f.pending = "schema_version: 1\n", false
		return set(200, map[string]any{"ok": true})
	case "/api/v1/vpn":
		return set(200, map[string]any{
			"connections": f.conns,
			"outside":     []map[string]any{{"label": "OUT-0001", "addresses": []string{"192.0.2.1", "192.0.2.9"}}, {"label": "OUT-0002", "addresses": []string{"198.51.100.1"}}},
			"tunnel_interfaces": []map[string]any{{"label": "TUN-0001", "id": 1, "virtual_router": "VR-01", "addresses": []string{}, "used_by": "site-b"},
				{"label": "TUN-0002", "id": 2, "virtual_router": "VR-01", "addresses": []string{}, "mtu": 1380, "used_by": ""}},
			"addresses": fakeAddresses, "tags": fakeTags,
			"certificates": []string{"gw1"}, "trusted_cas": []string{"partner-ca"}, "peer_certificates": []string{"branch"},
			"ike_profiles": []string{"p1-default"}, "ipsec_profiles": []string{"p2-default"}, "virtual_routers": []string{"VR-01"}, "pending": f.pending})
	case "/api/v1/objects":
		return set(200, map[string]any{"addresses": fakeAddresses, "tags": fakeTags, "pending": f.pending,
			"colors": []string{"red", "orange", "yellow", "green", "cyan", "blue", "purple", "gray"}})
	case "/api/v1/logout":
		delete(f.stage, token)
		return set(200, map[string]bool{"ok": true})
	}
	return set(404, map[string]string{"error": "not_found"})
}

var (
	fakeAddresses = []map[string]any{
		{"name": "site-b-gw", "value": "192.0.2.3", "kind": "host", "tags": []string{"prod"}, "used_by": []string{"site-b"}, "comment": "their <gateway>"},
		{"name": "branch-lan", "value": "10.2.0.0/16", "kind": "network", "tags": []string{}, "used_by": []string{}},
		{"name": "partner", "value": "vpn.example.net", "kind": "name", "tags": []string{"lab"}, "used_by": []string{}}}
	fakeTags = []map[string]any{
		{"name": "prod", "color": "red", "comment": "production", "used_by": []string{"Address site-b-gw", "VPN Connection site-b"}},
		{"name": "lab", "color": "green", "used_by": []string{}}}
)

type browser struct {
	t      *testing.T
	h      http.Handler
	cookie string
	from   string // the address it comes from, if not the usual one
}

func newBrowser(t *testing.T, mfa bool) (*browser, *fakeAPI, *Server) {
	api := &fakeAPI{mfa: mfa, stage: map[string]string{}, role: "superuser"}
	s, err := New(api)
	if err != nil {
		t.Fatal(err)
	}
	return &browser{t: t, h: s.Handler()}, api, s
}

func (b *browser) do(method, path string, form url.Values, origin string) *httptest.ResponseRecorder {
	var body *strings.Reader = strings.NewReader("")
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, "https://gw.example"+path, body)
	r.RemoteAddr = "192.0.2.50:40000"
	if b.from != "" {
		r.RemoteAddr = b.from
	}
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if b.cookie != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: b.cookie})
	}
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			b.cookie = c.Value
			if c.MaxAge < 0 {
				b.cookie = ""
			}
		}
	}
	return w
}

const own = "https://gw.example"

func TestLoginWithCodeAndStatus(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	// Not logged in: every page leads to the login page.
	if w := b.do("GET", "/status", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
	}
	if w := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"wrong"}}, own); w.Code != 401 || !strings.Contains(w.Body.String(), "not correct") {
		t.Fatalf("%d", w.Code)
	}
	w := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login/code" {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
	}
	// Password alone opens nothing.
	if w := b.do("GET", "/status", nil, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("the status page opened before the code: %d", w.Code)
	}
	// (that failed check ended the half-finished session, as it should)
	b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own)
	if w := b.do("POST", "/login/code", url.Values{"code": {"000000"}}, own); w.Code != 401 {
		t.Fatalf("a wrong code: %d", w.Code)
	}
	if w := b.do("POST", "/login/code", url.Values{"code": {"123456"}}, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/status" {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
	}
	w = b.do("GET", "/status", nil, "")
	body := w.Body.String() + b.do("GET", "/status?tab=interfaces", nil, "").Body.String()
	for _, want := range []string{`<span class="state up">up</span>`, "12 minutes", "1.5 KB", "IKEv2 · TUN-0001 on OUT-0001",
		`<span class="state down">down</span>`, "First steps", "gw-test", "unused", "management network"} {
		if w.Code != 200 || !strings.Contains(body, want) {
			t.Fatalf("%d: the overview lacks %q", w.Code, want)
		}
	}
	// What the gateway reports is shown as text, never as markup.
	if strings.Contains(body, "<b>odd</b>") || !strings.Contains(body, "&lt;b&gt;odd&lt;/b&gt;") {
		t.Fatal("status text was not escaped")
	}
	// One tunnel of two is up; nothing is styled in the page itself, since
	// the browser policy forbids inline styles.
	if !strings.Contains(body, `<div class="n">1 <span class="muted small">of 2</span></div>`) {
		t.Fatal("the count of tunnels that are up is wrong")
	}
	// Log out needs the form token of this session.
	if w := b.do("POST", "/logout", url.Values{"csrf": {"forged"}}, own); w.Code != http.StatusSeeOther {
		t.Fatalf("%d", w.Code)
	}
}

// F35 (D363): a link from another site comes without the cookie (it is
// SameSite=Strict); the answer must not delete the one the browser has. One
// that the API server refuses is deleted, one it was not asked about is not.
func TestALinkFromAnotherSiteLogsNobodyOut(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	kept := b.cookie
	b.cookie = ""
	for _, path := range []string{"/status", "/login", "/login/code", "/config"} {
		if w := b.do("GET", path, nil, ""); len(w.Result().Cookies()) != 0 {
			t.Errorf("%s without the cookie: %v", path, w.Result().Cookies())
		}
	}
	b.cookie = kept
	if w := b.do("GET", "/login", nil, ""); len(w.Result().Cookies()) != 0 {
		t.Errorf("the login page deletes the cookie")
	}
	api.away = true
	if w := b.do("GET", "/status", nil, ""); w.Code != http.StatusSeeOther || len(w.Result().Cookies()) != 0 {
		t.Errorf("the API server away: %d %v", w.Code, w.Result().Cookies())
	}
	api.away = false
	if w := b.do("GET", "/status", nil, ""); w.Code != 200 {
		t.Errorf("after that: %d", w.Code)
	}
	b.cookie = "not-a-session"
	if b.do("GET", "/status", nil, ""); b.cookie != "" {
		t.Error("a cookie the API server refused was kept")
	}
}

// F50 (D363): the forms carry the revision of the candidate their page was
// made from, and a change is asked for with it. When somebody else changed
// the candidate the page says so, and saving again then works.
func TestFormsCarryTheRevisionOfTheCandidate(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	if page := b.do("GET", "/config", nil, "").Body.String(); strings.Contains(page, `name="seen"`) {
		t.Error("a revision without one")
	}
	api.rev, api.text = 5, "schema_version: 1\n"
	for _, path := range []string{"/config", "/objects/tags", "/vpn/edit", "/changes"} {
		page := b.do("GET", path, nil, "").Body.String()
		if n, m := strings.Count(page, `name="csrf"`), strings.Count(page, `<input type="hidden" name="seen" value="5">`); n == 0 || n != m {
			t.Errorf("%s: %d forms, %d with the revision", path, n, m)
		}
	}
	tag := url.Values{"csrf": {csrf}, "seen": {"5"}, "action": {"save"}, "name": {"new"}, "color": {"red"}}
	if w := b.do("POST", "/objects/tags", tag, own); w.Code != http.StatusSeeOther || api.seen != 5 {
		t.Fatalf("%d, asked with %d: %s", w.Code, api.seen, w.Body.String())
	}
	// Somebody else's change.
	api.rev, api.others = 8, 8
	for _, c := range []struct {
		path string
		form url.Values
	}{{"/objects/tags", tag}, {"/config", url.Values{"csrf": {csrf}, "seen": {"5"}, "action": {"save"}, "text": {"schema_version: 1\n# mine\n"}}}} {
		api.others, api.rev = api.others+1, api.rev+1
		w := b.do("POST", c.path, c.form, own)
		if body := w.Body.String(); !strings.Contains(body, "somebody else changed the configuration meanwhile (bob)") {
			t.Fatalf("%s: %d %s", c.path, w.Code, body)
		} else if c.path == "/config" && !strings.Contains(body, "# mine") {
			t.Error("what was typed is gone")
		}
		if w = b.do("POST", c.path, c.form, own); strings.Contains(w.Body.String(), "somebody else") || api.seen != api.rev {
			t.Errorf("%s saved again: asked with %d, not %d: %s", c.path, api.seen, api.rev, w.Body.String())
		}
	}
	// The page of the text has the revision of the text on it.
	api.rev = 20
	if page := b.do("GET", "/config", nil, "").Body.String(); !strings.Contains(page, `name="seen" value="20"`) {
		t.Error("the page of the text has another revision")
	}
}

// A change that is in no line of the text is said (F51, F58, D363).
func TestTheChangesPageSaysWhatItDoesNotShow(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	api.text, api.pending = "", true
	if page := b.do("GET", "/changes", nil, "").Body.String(); !strings.Contains(page, "No line of the text is different") {
		t.Error("an empty difference is not explained")
	}
	api.text = "schema_version: 1\nlogin_notice: x\n"
	if page := b.do("GET", "/changes", nil, "").Body.String(); strings.Contains(page, "No line of the text is different") {
		t.Error("a difference that is shown is said not to be")
	}
}

func TestLogoutWithItsToken(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own)
	b.do("POST", "/login/code", url.Values{"code": {"123456"}}, own)
	page := b.do("GET", "/status", nil, "").Body.String()
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatal("no form token on the page")
	}
	b.do("POST", "/logout", url.Values{"csrf": {m[1]}}, own)
	if len(api.stage) != 0 {
		t.Fatal("the session was not ended at the API server")
	}
	if w := b.do("GET", "/status", nil, ""); w.Code != http.StatusSeeOther {
		t.Fatal("still logged in")
	}
}

func TestFirstLoginShowsTheKey(t *testing.T) {
	b, _, _ := newBrowser(t, false)
	w := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "ABCD EFGH IJKL MNOP") {
		t.Fatalf("%d\n%s", w.Code, w.Body.String())
	}
	if w := b.do("POST", "/login/enrol", url.Values{"code": {"123456"}}, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/status" {
		t.Fatalf("%d", w.Code)
	}
}

func TestRequestsFromOtherSitesAreRefused(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	for _, origin := range []string{"", "https://evil.example", "http://gw.example", "null"} {
		if w := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, origin); w.Code != http.StatusForbidden {
			t.Errorf("origin %q: %d", origin, w.Code)
		}
	}
	if len(api.calls) != 0 {
		t.Fatalf("a refused request reached the API server: %v", api.calls)
	}
}

func TestSecurityHeadersAndCookie(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	w := b.do("GET", "/login", nil, "")
	h := w.Header()
	for k, want := range map[string]string{
		"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
		"Cache-Control": "no-store", "Strict-Transport-Security": "max-age=31536000",
	} {
		if h.Get(k) != want {
			t.Errorf("%s = %q", k, h.Get(k))
		}
	}
	csp := h.Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") || !strings.Contains(csp, "script-src 'self';") {
		t.Errorf("CSP: %s", csp)
	}
	if strings.Contains(w.Body.String(), "<script") || strings.Contains(w.Body.String(), "http://") {
		t.Error("the page has a script or an outside address")
	}
	w = b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own)
	c := w.Result().Cookies()[0]
	if c.Name != "__Host-vgw" || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("cookie: %+v", c)
	}
	if w := b.do("GET", "/static/style.css", nil, ""); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "text/css") {
		t.Errorf("stylesheet: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
	if w := b.do("GET", "/static/layout.html", nil, ""); w.Code == 200 {
		t.Error("a template was served as a file")
	}
}

func TestLoginRateLimit(t *testing.T) {
	b, api, s := newBrowser(t, true)
	now := time.Unix(1700000000, 0)
	s.Now = func() time.Time { return now }
	for i := 0; i < loginsPerMinute; i++ {
		if w := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"wrong"}}, own); w.Code != 401 {
			t.Fatalf("attempt %d: %d", i, w.Code)
		}
	}
	n := len(api.calls)
	if w := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own); w.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d", w.Code)
	}
	if len(api.calls) != n {
		t.Fatal("a limited attempt reached the API server")
	}
	now = now.Add(61 * time.Second)
	if w := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own); w.Code != http.StatusSeeOther {
		t.Fatalf("still limited after a minute: %d", w.Code)
	}
}

// F44 (D363): a neighbour in the same IPv6 /64 does not use up the attempts
// of the admins there; its whole network has ten times as many, and who gave
// the right password gives the code whatever the neighbours do.
func TestLoginRateLimitInAnIPv6Network(t *testing.T) {
	b, api, s := newBrowser(t, true)
	now := time.Unix(1700000000, 0)
	s.Now = func() time.Time { return now }
	try := func(from, password string) int {
		b.from = "[" + from + "]:40000"
		return b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {password}}, own).Code
	}
	for i := 0; i <= loginsPerMinute; i++ {
		try("2001:db8::bad", "wrong")
	}
	if code := try("2001:db8::bad", "right"); code != http.StatusTooManyRequests {
		t.Errorf("the address that tries: %d", code)
	}
	if code := try("2001:db8::7", "right"); code != http.StatusSeeOther {
		t.Fatalf("its neighbour: %d", code)
	}
	cookie := b.cookie
	for i := 0; i < 10*loginsPerMinute; i++ {
		try(fmt.Sprintf("2001:db8::1:%x", i), "wrong")
	}
	if code := try("2001:db8::2:1", "right"); code != http.StatusTooManyRequests {
		t.Errorf("a new address of a network that tried %d times: %d", 10*loginsPerMinute, code)
	}
	// Who logged in from there before is not held up by the neighbours
	// (D364): the API server knows the address. Its own limit stays.
	api.known = "2001:db8::7"
	for i := 0; i < loginsPerMinute-1; i++ {
		if code := try(api.known, "right"); code != http.StatusSeeOther {
			t.Fatalf("an address somebody logs in from, time %d: %d", i+2, code)
		}
	}
	n := len(api.calls)
	if code := try(api.known, "right"); code != http.StatusTooManyRequests || len(api.calls) != n {
		t.Errorf("it tries %d times a minute: %d", loginsPerMinute+1, code)
	}
	now = now.Add(61 * time.Second)
	b.from, b.cookie = "[2001:db8::7]:40000", cookie
	if w := b.do("POST", "/login/code", url.Values{"code": {"123456"}}, own); w.Code != http.StatusSeeOther {
		t.Errorf("the code of who gave the right password: %d", w.Code)
	}
}

// in logs the browser in and returns the form token of the session.
func (b *browser) in() string {
	b.t.Helper()
	b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own)
	b.do("POST", "/login/code", url.Values{"code": {"123456"}}, own)
	page := b.do("GET", "/status", nil, "").Body.String()
	m := regexp.MustCompile(`name="csrf" value="([0-9a-f]{64})"`).FindStringSubmatch(page)
	if m == nil {
		b.t.Fatal("not logged in")
	}
	return m[1]
}

func TestInterfacesPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	if w := b.do("GET", "/interfaces", nil, ""); w.Code != http.StatusSeeOther {
		t.Fatalf("open without a login: %d", w.Code)
	}
	csrf := b.in()
	// The list: the interface name leads to its page; the management
	// interface is not listed; an interface without a label is unused (D184).
	body := b.do("GET", "/interfaces", nil, "").Body.String()
	for _, want := range []string{`<a href="/interfaces/edit?port=enX1"><strong><code>enX1</code></strong></a>`, `<span class="muted">Unused</span>`, "<th>Virtual Router</th>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the list lacks %q", want)
		}
	}
	for _, not := range []string{"enX0", "Set addresses", `name="label"`, ">Edit<", "Where it is", "held"} {
		if strings.Contains(body, not) {
			t.Errorf("the list has %q", not)
		}
	}
	// The interface's page: the label is chosen there, the comment is below
	// it, and the rest is in two tabs.
	body = b.do("GET", "/interfaces/edit?port=enX1", nil, "").Body.String()
	for _, want := range []string{"<h1>Interface enX1</h1>", `<select id="label" name="label" data-refresh data-seg>`, `<option value="">no label (unused)</option>`, `<option value="OUT-0001">Outside (OUT-0001), configured, not on an interface</option>`, `<option value="IN-0001">Inside (IN-0001)</option>`,
		`data-tab="ip"`, `data-tab="advanced"`, `<div class="panel" data-panel="advanced" hidden>`, `name="mtu"`, "Select a label first", `<input type="hidden" name="port" value="enX1">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of an unused interface lacks %q", want)
		}
	}
	if strings.Index(body, `name="comment"`) < strings.Index(body, `name="label"`) || strings.Index(body, `name="comment"`) > strings.Index(body, `data-tab="ip"`) || strings.Contains(body, `name="addresses"`) {
		t.Error("the comment is not between the label and the tabs, or an unused interface has an address list")
	}
	if w := b.do("GET", "/interfaces/edit?port=enX0", nil, ""); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/management/") {
		t.Errorf("the management interface has a page here: %d", w.Code)
	}
	post := func(v url.Values) *httptest.ResponseRecorder {
		v.Set("port", "enX1")
		return b.do("POST", "/interfaces/edit", v, own)
	}
	// Without the form token nothing is set.
	if w := post(url.Values{"label": {"OUT-0001"}, "action": {"save"}}); w.Code != http.StatusForbidden || api.label != "" {
		t.Fatalf("%d %q", w.Code, api.label)
	}
	// Choosing a label redraws the form for that kind of interface, and sets nothing.
	if body := post(url.Values{"csrf": {csrf}, "label": {"IN-0002"}, "action": {"refresh"}}).Body.String(); api.label != "" || !strings.Contains(body, `name="virtual_router"`) || !strings.Contains(body, `name="addresses"`) || strings.Contains(body, `name="gateways"`) || !strings.Contains(body, `<option value="IN-0002" selected>Inside (IN-0002)</option>`) {
		t.Error("the form did not follow the label chosen")
	}
	if body := post(url.Values{"csrf": {csrf}, "label": {"OUT-0002"}, "action": {"tab-advanced"}, "comment": {"to the ISP"}}).Body.String(); !strings.Contains(body, `<div class="panel" data-panel="ip" hidden>`) || !strings.Contains(body, `value="to the ISP"`) || !strings.Contains(body, `name="gateways"`) {
		t.Error("the other tab did not open with what was typed")
	}
	// The default gateway is a tab of an Outside interface, and of no other.
	if body := post(url.Values{"csrf": {csrf}, "label": {"OUT-0002"}, "action": {"tab-gateway"}}).Body.String(); !strings.Contains(body, `data-tab="gateway" formnovalidate aria-current="page">Default Gateway</button>`) || !strings.Contains(body, `<div class="panel" data-panel="gateway">`) {
		t.Error("an Outside interface has no Default Gateway tab")
	}
	if body := post(url.Values{"csrf": {csrf}, "label": {"IN-0002"}, "tab": {"gateway"}, "action": {"refresh"}}).Body.String(); strings.Contains(body, "Default Gateway") || !strings.Contains(body, `<div class="panel" data-panel="ip">`) {
		t.Error("an Inside interface has a Default Gateway tab, or no tab is open")
	}
	// A label the configuration has an interface for, and no interface
	// carries, is offered whatever its number: a replaced machine takes
	// over the labels of the old one (D195). The configuration of this
	// test has OUT-0001; the next free Outside label is then OUT-0002.
	if body := b.do("GET", "/interfaces/edit?port=enX1", nil, "").Body.String(); !strings.Contains(body, `<option value="OUT-0001">Outside (OUT-0001), configured, not on an interface</option>`) || !strings.Contains(body, `<option value="OUT-0002">Outside (OUT-0002)</option>`) {
		t.Error("a configured label that is on no interface is not offered")
	}
	// A label the other cluster member gave, for which this gateway has no
	// interface of the same name, is known here all the same: it is said on
	// the list and offered on every interface's page (D198).
	api.waiting = map[string]string{"IN-0007": "eth5"}
	if body := b.do("GET", "/interfaces", nil, "").Body.String(); !strings.Contains(body, "Labels that wait for an interface") || !strings.Contains(body, `<span class="chip in">IN-0007</span>`) {
		t.Error("the list does not say that a label waits")
	}
	if body := b.do("GET", "/interfaces/edit?port=enX1", nil, "").Body.String(); !strings.Contains(body, `<option value="IN-0007">Inside (IN-0007), on eth5 of the other member</option>`) {
		t.Error("a label that waits is not offered")
	}
	api.waiting = nil
	// Tags (D203): a tab on the interface's page, sent with the interface;
	// and the list is narrowed to a tag.
	if body := b.do("GET", "/interfaces/edit?port=enX1", nil, "").Body.String(); !strings.Contains(body, `data-tab="tags"`) || !strings.Contains(body, `<div class="panel" data-panel="tags" hidden>`) {
		t.Error("the interface's page has no Tags tab")
	}
	api.label = "OUT-0001"
	if w := post(url.Values{"csrf": {csrf}, "label": {"OUT-0001"}, "tags": {"prod", "site-a"}, "action": {"save"}}); !strings.Contains(api.gone, `"tags":["prod","site-a"]`) {
		t.Errorf("%d: the tags were not sent: %s", w.Code, api.gone)
	}
	if w := post(url.Values{"csrf": {csrf}, "label": {"OUT-0001"}, "action": {"save"}}); !strings.Contains(api.gone, `"tags":[]`) {
		t.Errorf("%d: no tag ticked did not clear the tags: %s", w.Code, api.gone)
	}
	api.label = ""
	if body := b.do("GET", "/interfaces?tag=prod", nil, "").Body.String(); !strings.Contains(body, "The list shows only the interfaces with the tag") || !strings.Contains(body, "No interface has that tag") || strings.Contains(body, "enX1") {
		t.Error("the list is not narrowed to the tag")
	}
	// A label alone: it is set, and nothing is written to the configuration.
	api.gone = ""
	if w := post(url.Values{"csrf": {csrf}, "label": {"OUT-0002"}, "action": {"save"}}); api.label != "OUT-0002" || w.Header().Get("Location") != "/interfaces?done=label" || api.gone != "" {
		t.Fatalf("label %q, %d %s, sent %q", api.label, w.Code, w.Header().Get("Location"), api.gone)
	}
	if body := b.do("GET", "/interfaces?done=label", nil, "").Body.String(); !strings.Contains(body, "takes effect at the next commit") || !strings.Contains(body, `<span class="chip out">OUT-0002</span>`) {
		t.Error("the label set is not shown")
	}
	// Another label together with addresses: the label, then the interface.
	if w := post(url.Values{"csrf": {csrf}, "label": {"OUT-0003"}, "addresses": {"198.51.100.3/255.255.255.0"}, "gateways": {"198.51.100.1"}, "action": {"save"}}); api.label != "OUT-0003" || w.Header().Get("Location") != "/interfaces?done=labeled" ||
		!strings.HasPrefix(api.gone, "PUT /api/v1/interfaces/OUT-0003 ") || !strings.Contains(api.gone, `"addresses":["198.51.100.3/24"]`) {
		t.Fatalf("label %q, %s, sent %q", api.label, w.Header().Get("Location"), api.gone)
	}
	// A refusal is shown, and addresses need a label.
	api.label = ""
	if body := post(url.Values{"csrf": {csrf}, "label": {"bad"}, "action": {"save"}}).Body.String(); !strings.Contains(body, "not a label that can be assigned") {
		t.Error("the refusal was not shown")
	}
	if body := post(url.Values{"csrf": {csrf}, "label": {""}, "addresses": {"10.0.0.1/24"}, "action": {"save"}}).Body.String(); !strings.Contains(body, "select a label for it") {
		t.Error("addresses were taken without a label")
	}
	// Deleting the interface gives its label up too: the commit frees it (D194).
	api.label = "OUT-0003"
	if w := post(url.Values{"csrf": {csrf}, "label": {"OUT-0003"}, "action": {"delete"}}); w.Header().Get("Location") != "/interfaces?done=freed" || !strings.HasPrefix(api.gone, "DELETE /api/v1/interfaces/OUT-0003?clear_label=1") {
		t.Fatalf("%s, sent %q", w.Header().Get("Location"), api.gone)
	}
	if body := b.do("GET", "/interfaces?done=freed", nil, "").Body.String(); !strings.Contains(body, "the interface is unused and its label is free") {
		t.Error("the page does not say that the label is freed")
	}
	// No label: the interface is unused again.
	api.label = "OUT-0003"
	if w := post(url.Values{"csrf": {csrf}, "label": {""}, "action": {"save"}}); api.label != "" || w.Header().Get("Location") != "/interfaces?done=unused" {
		t.Fatalf("not cleared: %q %s", api.label, w.Header().Get("Location"))
	}
}

func TestConfigurationPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	api.text = "schema_version: 1\n"
	csrf := b.in()
	if body := b.do("GET", "/config", nil, "").Body.String(); !strings.Contains(body, "schema_version: 1") || !strings.Contains(body, "same as the running") {
		t.Fatalf("%s", body)
	}
	post := func(action, text string) string {
		return b.do("POST", "/config", url.Values{"csrf": {csrf}, "action": {action}, "text": {text}}, own).Body.String()
	}
	// Saved, valid, pending.
	body := post("save", "schema_version: 1\ninterfaces: []\n")
	if !strings.Contains(body, "The text is saved as the candidate configuration") || !strings.Contains(body, "is different from the running") {
		t.Fatalf("%s", body)
	}
	// Not a configuration: what was typed stays on the page.
	body = post("save", "interfaces: [oops")
	if !strings.Contains(body, "cannot be read") || !strings.Contains(body, "interfaces: [oops") {
		t.Fatalf("%s", body)
	}
	// Problems stop a commit.
	body = post("commit", "invalid: true\n")
	if !strings.Contains(body, "interface OUT-0009: wrong") || strings.Contains(body, "The changes are committed.") || !api.pending {
		t.Fatalf("%s", body)
	}
	body = post("commit", "schema_version: 1\n")
	if !strings.Contains(body, "The changes are committed.") || !strings.Contains(body, "interface OUT-0001 is enX1") || api.pending {
		t.Fatalf("%s", body)
	}
	// Markup in a configuration is shown as text.
	body = post("save", "comment: </textarea><b>x</b>\n")
	if strings.Contains(body, "</textarea><b>") {
		t.Fatal("configuration text was not escaped")
	}
	// Without the form token nothing happens.
	api.text = "kept"
	if w := b.do("POST", "/config", url.Values{"action": {"discard"}}, own); w.Code != http.StatusForbidden || api.text != "kept" {
		t.Fatalf("%d", w.Code)
	}
	if body := post("discard", ""); !strings.Contains(body, "discarded") {
		t.Fatalf("%s", body)
	}
}

func TestVPNConnectionForm(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	api.conns = []map[string]any{{"name": "site-b", "enabled": true, "outside_interface": "OUT-0001", "local_address": "192.0.2.9",
		"peer_address": "192.0.2.3", "local_auth": "psk", "peer_auth": "psk", "psk": "********", "ike_profile": "p1-default",
		"ipsec_profile": "p2-default", "tunnel_interface": "TUN-0001", "proxy_id_family": "both", "negotiation": "initiate",
		"proxy_id_local": []string{"10.1.0.0/16"}, "proxy_id_remote": []string{}}}
	csrf := b.in()

	list := b.do("GET", "/vpn", nil, "").Body.String()
	if !strings.Contains(list, "site-b") || !strings.Contains(list, "TUN-0001") {
		t.Fatalf("%s", list)
	}

	// A new VPN Connection: the first Outside interface, its first address,
	// a free Tunnel Interface, IPv4 preselected.
	form := b.do("GET", "/vpn/edit", nil, "").Body.String()
	// The peer's addresses and the Proxy IDs are list boxes (D300).
	for _, want := range []string{`data-listbox data-name="peer_addresses"`, `data-listbox data-name="proxy_id_local"`, `data-listbox data-name="proxy_id_remote"`} {
		if !strings.Contains(form, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	if strings.Contains(form, "<textarea") {
		t.Error("a text box is left on the form")
	}
	for _, want := range []string{`<option value="192.0.2.1" selected>`, `<option value="192.0.2.9">`, `<option value="new" selected>Create a new one (TUN-0003)</option>`, `<option>TUN-0002</option>`, `value="ipv4" checked`} {
		if !strings.Contains(form, want) {
			t.Errorf("the new form lacks %s", want)
		}
	}
	if strings.Contains(form, "198.51.100.1") || strings.Contains(form, ">TUN-0001<") {
		t.Error("the form offers an address of another interface, or a taken Tunnel Interface")
	}

	// The Outside interface changes: the Local Address list follows, and
	// nothing is saved.
	vals := url.Values{"csrf": {csrf}, "new": {"1"}, "name": {"site-c"}, "enabled": {"1"}, "outside_interface": {"OUT-0002"},
		"local_address": {"192.0.2.1"}, "peer_addresses": {"198.51.100.9"}, "local_auth": {"psk"}, "peer_auth": {"psk"},
		"ike_profile": {"p1-default"}, "ipsec_profile": {"p2-default"}, "tunnel_interface": {"TUN-0002"}, "proxy_id_family": {"ipv4"},
		"negotiation": {"initiate"}, "action": {"refresh"}}
	form = b.do("POST", "/vpn/edit", vals, own).Body.String()
	if !strings.Contains(form, `<option value="198.51.100.1" selected>`) || strings.Contains(form, `"192.0.2.1"`) || api.put != nil {
		t.Fatalf("after choosing OUT-0002:\n%s", form)
	}
	if !strings.Contains(form, `value="site-c"`) || !strings.Contains(form, `value="198.51.100.9"`) {
		t.Fatal("what was typed was lost in the redraw")
	}

	// Saved.
	vals.Set("action", "save")
	vals.Set("local_address", "198.51.100.1")
	vals.Set("psk", "a-freshly-typed-key")
	vals.Set("proxy_id_local", "10.5.0.0/16\r\n\r\n 10.6.0.0/16 ")
	w := b.do("POST", "/vpn/edit", vals, own)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/vpn?done=saved" {
		t.Fatalf("%d %s\n%s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if api.put["name"] != "site-c" || api.put["outside_interface"] != "OUT-0002" || api.put["psk"] != "a-freshly-typed-key" || len(api.put["proxy_id_local"].([]any)) != 2 {
		t.Fatalf("sent: %v", api.put)
	}
	// "Create a new one": the Tunnel Interface is made first and then named.
	vals.Set("name", "site-d")
	vals.Set("tunnel_interface", "new")
	vals.Set("new_tunnel_vr", "VR-01")
	vals.Set("new_tunnel_addresses", "169.254.9.1/30")
	b.do("POST", "/vpn/edit", vals, own)
	if api.gone != "PUT 3" || api.put["tunnel_interface"] != "TUN-0003" || api.put["name"] != "site-d" {
		t.Fatalf("tunnel %q, sent %v", api.gone, api.put)
	}

	// Editing: the key field is empty, and leaving it so keeps the key.
	form = b.do("GET", "/vpn/edit?name=site-b", nil, "").Body.String()
	if strings.Contains(form, "********") || !strings.Contains(form, "unchanged. Type a new one to replace it.") || !strings.Contains(form, `<option value="192.0.2.9" selected>`) {
		t.Fatalf("%s", form)
	}
	if !strings.Contains(form, `<option selected>TUN-0001</option>`) {
		t.Error("its own Tunnel Interface is not offered")
	}
	vals = url.Values{"csrf": {csrf}, "name": {"site-b"}, "enabled": {"1"}, "outside_interface": {"OUT-0001"}, "local_address": {"192.0.2.9"},
		"peer_addresses": {"192.0.2.33"}, "local_auth": {"psk"}, "peer_auth": {"psk"}, "ike_profile": {"p1-default"},
		"ipsec_profile": {"p2-default"}, "tunnel_interface": {"TUN-0001"}, "proxy_id_family": {"both"}, "negotiation": {"initiate"}, "action": {"save"}}
	b.do("POST", "/vpn/edit", vals, own)
	if api.put["psk"] != "********" || api.put["peer_address"] != "192.0.2.33" {
		t.Fatalf("sent: %v", api.put)
	}
	// Each line of the list box is one address, in order (D300); the
	// Proxy IDs come from list boxes too.
	vals["peer_addresses"] = []string{"192.0.2.33", "", "gw.example.net"}
	vals["proxy_id_local"] = []string{"10.1.0.0/255.255.0.0", ""}
	b.do("POST", "/vpn/edit", vals, own)
	if fmt.Sprint(api.put["peer_address"]) != "[192.0.2.33 gw.example.net]" || fmt.Sprint(api.put["proxy_id_local"]) != "[10.1.0.0/16]" {
		t.Fatalf("sent: %v", api.put)
	}
	delete(vals, "proxy_id_local")
	// One choice of authentication for both sides (D301).
	if !strings.Contains(form, `name="auth_mode"`) || strings.Contains(form, `name="local_auth"`) || strings.Contains(form, `name="peer_psk"`) {
		t.Error("the form lacks the one choice of authentication, or still has a choice per side")
	}
	vals.Set("auth_mode", "psk2")
	vals.Set("action", "refresh")
	if body := b.do("POST", "/vpn/edit", vals, own).Body.String(); !strings.Contains(body, `name="peer_psk"`) || !strings.Contains(body, "Key the peer sends") {
		t.Error("two keys: the second field is not shown")
	}
	vals.Set("action", "save")
	vals.Set("psk", "the-key-we-send")
	vals.Set("peer_psk", "the-key-they-send")
	b.do("POST", "/vpn/edit", vals, own)
	if api.put["local_auth"] != "psk" || api.put["peer_auth"] != "psk" || api.put["psk"] != "the-key-we-send" || api.put["peer_psk"] != "the-key-they-send" {
		t.Fatalf("two keys: sent %v", api.put)
	}
	vals.Set("auth_mode", "psk")
	b.do("POST", "/vpn/edit", vals, own)
	if api.put["peer_psk"] != "" || api.put["psk"] != "the-key-we-send" {
		t.Fatalf("one key: sent %v", api.put)
	}
	vals.Set("auth_mode", "certificate")
	b.do("POST", "/vpn/edit", vals, own)
	if api.put["local_auth"] != "certificate" || api.put["peer_auth"] != "certificate" || api.put["psk"] != "" || api.put["peer_psk"] != "" {
		t.Fatalf("certificates: sent %v", api.put)
	}
	vals.Del("auth_mode")
	vals.Del("peer_psk")
	vals.Set("psk", "")
	// Saved with problems: the form stays open and shows them.
	vals.Set("peer_addresses", "bad")
	if body := b.do("POST", "/vpn/edit", vals, own).Body.String(); !strings.Contains(body, "peer address is wrong") {
		t.Fatalf("%s", body)
	}
	// A new one with the name of an existing one is refused.
	vals.Set("new", "1")
	if body := b.do("POST", "/vpn/edit", vals, own).Body.String(); !strings.Contains(body, "exists already") {
		t.Fatalf("%s", body)
	}
	vals.Set("new", "")
	vals.Set("action", "delete")
	if w := b.do("POST", "/vpn/edit", vals, own); w.Code != http.StatusSeeOther || api.gone != "site-b" {
		t.Fatalf("%d %q", w.Code, api.gone)
	}
	// Without the form token nothing is sent.
	api.put = nil
	vals.Del("csrf")
	vals.Set("action", "save")
	if w := b.do("POST", "/vpn/edit", vals, own); w.Code != http.StatusForbidden || api.put != nil {
		t.Fatalf("%d", w.Code)
	}
	// Tunnel Interfaces and the commit button.
	b.do("POST", "/tunnels", url.Values{"csrf": {csrf}, "action": {"add"}, "id": {"7"}, "virtual_router": {"VR-01"}, "addresses": {"169.254.7.1/30"}}, own)
	if api.gone != "PUT 7" {
		t.Fatalf("%q", api.gone)
	}
	if body := b.do("POST", "/commit", url.Values{"csrf": {csrf}}, own).Body.String(); !strings.Contains(body, "The changes are committed.") {
		t.Fatalf("%s", body)
	}
	if w := b.do("GET", "/static/form.js", nil, ""); w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("script: %d %s", w.Code, w.Header().Get("Content-Type"))
	}
}

func TestInterfaceAndRoutingForms(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()

	page := b.do("GET", "/interfaces", nil, "").Body.String()
	// One list: a label that is on no interface of this gateway is in it
	// too, and there is no second box (D192).
	if strings.Contains(page, "Configured interfaces") || !strings.Contains(page, "<th>Comment</th>") || !strings.Contains(page, "not on an interface") || !strings.Contains(page, `/interfaces/edit?label=OUT-0001`) {
		t.Fatalf("%s", page)
	}
	form := b.do("GET", "/interfaces/edit?label=OUT-0001", nil, "").Body.String()
	if !strings.Contains(form, `name="addresses" value="192.0.2.1/24"`) || !strings.Contains(form, `value="OUT-0001"`) || !strings.Contains(form, "readonly") {
		t.Fatalf("%s", form)
	}
	// Several addresses, one per line.
	w := b.do("POST", "/interfaces/edit", url.Values{"csrf": {csrf}, "new": {"1"}, "label": {"in-0001"}, "virtual_router": {"VR-01"},
		"addresses": {"10.1.0.1/24\r\nfd00:1::1/64\r\n"}, "action": {"save"}}, own)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(api.gone, "PUT /api/v1/interfaces/IN-0001 ") || !strings.Contains(api.gone, `"addresses":["10.1.0.1/24","fd00:1::1/64"]`) {
		t.Fatalf("%d %s", w.Code, api.gone)
	}
	// A new interface with the label of a configured one is refused here.
	api.gone = ""
	if body := b.do("POST", "/interfaces/edit", url.Values{"csrf": {csrf}, "new": {"1"}, "label": {"OUT-0001"}, "action": {"save"}}, own).Body.String(); !strings.Contains(body, "configured already") || api.gone != "" {
		t.Fatalf("%s", body)
	}
	// Problems keep the form open, with what was typed.
	body := b.do("POST", "/interfaces/edit", url.Values{"csrf": {csrf}, "new": {"1"}, "label": {"IN-0009"}, "addresses": {"10.9.0.1/24"}, "action": {"save"}}, own).Body.String()
	if !strings.Contains(body, "does not exist") || !strings.Contains(body, `name="addresses" value="10.9.0.1/24"`) {
		t.Fatalf("%s", body)
	}
	if w := b.do("POST", "/interfaces/edit", url.Values{"csrf": {csrf}, "label": {"OUT-0001"}, "action": {"delete"}}, own); w.Code != http.StatusSeeOther || !strings.HasPrefix(api.gone, "DELETE /api/v1/interfaces/OUT-0001") {
		t.Fatalf("%d %s", w.Code, api.gone)
	}

	// The page has two tabs (D370): the Virtual Routers, one line each with
	// a way in, and the Outside interfaces' routing tables.
	page = b.do("GET", "/routing", nil, "").Body.String()
	for _, want := range []string{`<nav class="tabs" aria-label="Parts of the routing">`,
		`<a href="/routing" aria-current="page">Virtual Routers <span class="count">`, `<a href="/routing?tab=outside">Outside Interfaces</a>`,
		`<a href="/routing/vr?name=VR-01"><strong>VR-01</strong></a>`, "AS 65001 · 1 of 2 neighbors up", "2 interfaces", "Add Virtual Router"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Virtual Routers tab lacks %q", want)
		}
	}
	if strings.Contains(page, "10.9.0.0/16") || strings.Contains(page, "<h2>VR-01</h2>") || strings.Contains(page, `href="/routes"`) || strings.Contains(page, "<h2>OUT-0001</h2>") {
		t.Error("the Virtual Routers tab shows a routing table, or the menu still has the routing table")
	}
	page = b.do("GET", "/routing?tab=outside", nil, "").Body.String()
	for _, want := range []string{`<a href="/routing">Virtual Routers <span class="count">`, `<a href="/routing?tab=outside" aria-current="page">Outside Interfaces</a>`,
		"<h2>OUT-0001</h2>", "Outside interface: the routes to the peers · 1 route<"} {
		if !strings.Contains(page, want) {
			t.Errorf("the Outside Interfaces tab lacks %q", want)
		}
	}
	if strings.Contains(page, "Add Virtual Router") || strings.Contains(page, `<a href="/routing/vr?name=VR-01"><strong>VR-01</strong></a>`) || strings.Contains(page, "<h2>VR-01</h2>") {
		t.Error("the Outside Interfaces tab shows the Virtual Routers")
	}
	// The tables of the Outside interfaces line up: each has the same fixed
	// column widths, whatever its content.
	if n, cols := strings.Count(page, `<table class="routes">`), strings.Count(page, routeCols); n == 0 || n != cols {
		t.Errorf("%d route tables, %d with the fixed columns", n, cols)
	}
	// One Virtual Router: tabs, General first.
	page = b.do("GET", "/routing/vr?name=vr-01", nil, "").Body.String()
	for _, want := range []string{"<h1>VR-01</h1>", `<a href="/routing">Virtual Routers</a>`, `<a href="/routing/vr?name=VR-01&amp;tab=general" aria-current="page">General</a>`,
		`tab=static">Static Routes <span class="count">2</span></a>`, `href="/routing/bgp?vr=VR-01">BGP <span class="count">2</span></a>`, `href="/routing/ospf?vr=VR-01">OSPF <span class="count">2</span></a>`,
		`tab=nat">NAT <span class="count">2</span></a>`, `tab=routes">Routing Table</a>`, "<td>Tunnel Interface</td>", "<td>Inside interface</td>", `href="/interfaces/loopback/edit?new=1&amp;vr=VR-01">Add Loopback Interface</a>`, "Delete VR-01"} {
		if !strings.Contains(page, want) {
			t.Errorf("the General tab lacks %q", want)
		}
	}
	if strings.Contains(page, "10.9.0.0/16") || strings.Contains(page, "neighbor-add") {
		t.Error("the General tab shows another tab's content")
	}
	for _, path := range []string{"/routing/vr?name=VR-09", "/routing/vr", "/routes"} {
		if w := b.do("GET", path, nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing" {
			t.Errorf("%s: %d %s", path, w.Code, w.Header().Get("Location"))
		}
	}
	page = b.do("GET", "/routing/vr?name=VR-01&tab=static", nil, "").Body.String()
	if !strings.Contains(page, "10.9.0.0/16") || !strings.Contains(page, "through TUN-0001") || !strings.Contains(page, "discard") ||
		!strings.Contains(page, `tab=static" aria-current="page">Static Routes`) || strings.Contains(page, "neighbor-add") || strings.Contains(page, `value="vr-delete"`) {
		t.Fatalf("%s", page)
	}
	// Adding a route sends the whole list with the new one at the end, and
	// shows the same tab of the same Virtual Router again.
	page = b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"route-add"}, "destination": {"10.7.0.0/16"},
		"next_hop": {"ip"}, "gateway": {"10.1.0.254"}, "interface": {"IN-0001"}, "metric": {"20"}}, own).Body.String()
	if !strings.Contains(page, `tab=static" aria-current="page"`) || !strings.Contains(page, "The change is saved to the candidate configuration.") {
		t.Errorf("after adding a route the Static Routes tab is not shown")
	}
	if !strings.HasPrefix(api.gone, "PUT /api/v1/virtual-routers/VR-01 ") || strings.Count(api.gone, `"destination"`) != 3 || !strings.Contains(api.gone, `"gateway":"10.1.0.254","interface":"IN-0001","metric":20`) {
		t.Fatalf("%s", api.gone)
	}
	// Deleting the first leaves the second.
	b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"route-delete"}, "index": {"0"}}, own)
	if strings.Contains(api.gone, "10.9.0.0/16") || !strings.Contains(api.gone, "10.8.0.0/16") {
		t.Fatalf("%s", api.gone)
	}
	if body := b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "action": {"route-delete"}, "index": {"9"}}, own).Body.String(); !strings.Contains(body, "not in the configuration now") {
		t.Fatalf("%s", body)
	}
	// A new Virtual Router is opened at once.
	if w := b.do("POST", "/routing", url.Values{"csrf": {csrf}, "vr": {"vr-02"}, "action": {"vr-add"}}, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing/vr?name=VR-02" {
		t.Errorf("after adding: %d %s", w.Code, w.Header().Get("Location"))
	}
	if !strings.HasPrefix(api.gone, "PUT /api/v1/virtual-routers/VR-02 ") {
		t.Fatalf("%s", api.gone)
	}
	// Loopbacks have their own pages under Interfaces (D209).
	page = b.do("GET", "/interfaces/loopback", nil, "").Body.String()
	for _, want := range []string{"<h1>Loopback Interfaces</h1>", `href="/interfaces/loopback/edit?new=1">Add Loopback Interface</a>`, `href="/interfaces/loopback" aria-current="page">Loopback</a>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Loopback list lacks %q", want)
		}
	}
	page = b.do("GET", "/interfaces/loopback/edit?new=1&vr=VR-01", nil, "").Body.String()
	for _, want := range []string{"<h1>Add Loopback Interface</h1>", `name="id" type="text" inputmode="numeric" maxlength="4" value="1"`, "<option selected>VR-01</option>", ">Tags</button>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page of a new loopback lacks %q", want)
		}
	}
	api.gone = ""
	page = b.do("POST", "/interfaces/loopback", url.Values{"csrf": {csrf}, "action": {"tab-tags"}, "new": {"1"}, "id": {"3"}, "virtual_router": {"VR-01"}, "addresses": {"10.255.0.3/32"}}, own).Body.String()
	if api.gone != "" || !strings.Contains(page, `<div class="panel" data-panel="tags">`) || !strings.Contains(page, "10.255.0.3/32") {
		t.Errorf("a tab button of the loopback page: sent %q", api.gone)
	}
	if w := b.do("POST", "/interfaces/loopback", url.Values{"csrf": {csrf}, "action": {"save"}, "new": {"1"}, "id": {"3"}, "virtual_router": {"VR-01"}, "addresses": {"10.255.0.3/32"}, "comment": {"router ID"}}, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/interfaces/loopback?done=saved" {
		t.Errorf("after adding a loopback: %d %s", w.Code, w.Header().Get("Location"))
	}
	if !strings.HasPrefix(api.gone, "PUT /api/v1/loopbacks/3 ") || !strings.Contains(api.gone, "10.255.0.3/32") {
		t.Fatalf("%s", api.gone)
	}
	api.gone = ""
	if w := b.do("POST", "/routing", url.Values{"vr": {"VR-01"}, "action": {"vr-delete"}}, own); w.Code != http.StatusForbidden || api.gone != "" {
		t.Fatalf("without the form token: %d %s", w.Code, api.gone)
	}
}

func TestCertificatesPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	// The three kinds of certificate object each have a page; each lists
	// only its own kind.
	page := b.do("GET", "/objects/certificates", nil, "").Body.String()
	if strings.Contains(page, "<strong>site-ca</strong>") || !strings.Contains(page, `<a href="/objects/certificates?show=gw1#shown"><strong>gw1</strong></a>`) || strings.Contains(page, ">Show</button>") || !strings.Contains(page, "192.0.2.1") ||
		!strings.Contains(page, "this gateway's") || !strings.Contains(page, "<strong>branch</strong>") || !strings.Contains(page, "a peer's") || !strings.Contains(page, "Issue a certificate") {
		t.Fatalf("%s", page)
	}
	page = b.do("GET", "/objects/cas", nil, "").Body.String()
	if !strings.Contains(page, "<h1>Certificate Authorities</h1>") || !strings.Contains(page, "<strong>site-ca</strong>") || strings.Contains(page, "<strong>gw1</strong>") ||
		!strings.Contains(page, "Create a CA on this gateway") || strings.Contains(page, "Issue a certificate") {
		t.Fatalf("%s", page)
	}
	page = b.do("GET", "/objects/trusted-cas", nil, "").Body.String()
	if !strings.Contains(page, "<h1>Trusted CAs</h1>") || !strings.Contains(page, "<strong>partner-ca</strong>") || !strings.Contains(page, "valid until 2027-02-02") ||
		strings.Contains(page, "<strong>site-ca</strong>") || !strings.Contains(page, "Import a revocation list") || !strings.Contains(page, `<option>partner-ca</option>`) {
		t.Fatalf("%s", page)
	}
	// The old address leads to the new one.
	if w := b.do("GET", "/pki", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/objects/certificates" {
		t.Errorf("/pki: %d %s", w.Code, w.Header().Get("Location"))
	}
	b.do("POST", "/objects/certificates", url.Values{"csrf": {csrf}, "action": {"issue"}, "name": {"gw2"}, "ca": {"site-ca"}, "sans": {"192.0.2.2\r\ngw2.example.com"}}, own)
	if !strings.Contains(api.gone, `"action":"issue"`) || !strings.Contains(api.gone, `"sans":["192.0.2.2","gw2.example.com"]`) || strings.Contains(api.gone, "key_type") {
		t.Fatalf("%s", api.gone)
	}
	// The key's type (D345): the forms offer what the gateway makes, and
	// the choice goes to the API with the action that makes a key only.
	for _, path := range []string{"/objects/cas", "/objects/certificates"} {
		page := b.do("GET", path, nil, "").Body.String()
		for _, k := range pki.Offered {
			if !strings.Contains(page, `<option value="`+string(k)+`"`) {
				t.Errorf("%s does not offer %s", path, k)
			}
		}
		// ML-DSA-44 is not made (D346).
		if strings.Contains(page, "mldsa44") || strings.Contains(page, "ML-DSA-44:") {
			t.Errorf("%s offers ML-DSA-44", path)
		}
	}
	b.do("POST", "/objects/cas", url.Values{"csrf": {csrf}, "action": {"ca-create"}, "name": {"pq-ca"}, "key_type": {"mldsa87"}}, own)
	if !strings.Contains(api.gone, `"action":"ca-create"`) || !strings.Contains(api.gone, `"key_type":"mldsa87"`) {
		t.Fatalf("%s", api.gone)
	}
	b.do("POST", "/objects/certificates", url.Values{"csrf": {csrf}, "action": {"issue"}, "name": {"gw3"}, "ca": {"pq-ca"}, "key_type": {"mldsa87"}}, own)
	if !strings.Contains(api.gone, `"key_type":"mldsa87"`) {
		t.Fatalf("%s", api.gone)
	}
	b.do("POST", "/objects/certificates", url.Values{"csrf": {csrf}, "action": {"issue"}, "name": {"gw3"}, "ca": {"pq-ca"}, "key_type": {"mldsa65"}}, own)
	if !strings.Contains(api.gone, `"key_type":"mldsa65"`) {
		t.Fatalf("%s", api.gone)
	}
	b.do("POST", "/objects/certificates", url.Values{"csrf": {csrf}, "action": {"delete"}, "name": {"gw3"}, "key_type": {"mldsa87"}, "sure": {"1"}}, own)
	if strings.Contains(api.gone, "key_type") {
		t.Fatalf("%s", api.gone)
	}
	if page := b.do("GET", "/objects/trusted-cas", nil, "").Body.String(); !strings.Contains(page, "ML-DSA-87 <span class=\"muted\">(post-quantum)</span>") {
		t.Errorf("the key is not shown:\n%s", page)
	}
	// The import form's kind decides the action.
	b.do("POST", "/objects/trusted-cas", url.Values{"csrf": {csrf}, "action": {"import"}, "kind": {"import-trust"}, "name": {"peer-ca"}, "pem": {"-----BEGIN CERTIFICATE-----"}}, own)
	if !strings.Contains(api.gone, `"action":"import-trust"`) {
		t.Fatalf("%s", api.gone)
	}
	if body := b.do("POST", "/objects/certificates", url.Values{"csrf": {csrf}, "action": {"import"}, "kind": {"import-peer"}, "name": {"x"}, "pem": {"not PEM"}}, own).Body.String(); !strings.Contains(body, "not a certificate in PEM form") {
		t.Fatalf("%s", body)
	}
	// Clicking a name shows the certificate as text, on each of the three pages.
	for _, path := range []string{"/objects/certificates?show=gw1", "/objects/cas?show=site-ca", "/objects/trusted-cas?show=partner-ca"} {
		api.gone = ""
		shown := b.do("GET", path, nil, "").Body.String()
		if !strings.Contains(shown, `<div class="card" id="shown">`) || !strings.Contains(shown, "-----BEGIN CERTIFICATE-----") || strings.Contains(shown, "MIIB<x>") ||
			!strings.Contains(api.gone, `"action":"show"`) || !strings.Contains(shown, ">Close</a>") || !strings.Contains(shown, `name="action" value="delete">Delete</button>`) {
			t.Errorf("%s does not show the certificate: asked %s", path, api.gone)
		}
	}
	// Delete, from the shown certificate (D262): the page says what kind it is.
	for path, want := range map[string]string{"/objects/certificates": `"kind":"cert"`, "/objects/cas": `"kind":"ca"`, "/objects/trusted-cas": `"kind":"trusted"`} {
		gone := b.do("POST", path, url.Values{"csrf": {csrf}, "action": {"delete"}, "name": {"old"}, "sure": {"1"}}, own).Body.String()
		if !strings.Contains(api.gone, `"action":"delete"`) || !strings.Contains(api.gone, want) || !strings.Contains(api.gone, `"name":"old"`) || !strings.Contains(gone, "old was deleted.") {
			t.Errorf("delete on %s: asked %s", path, api.gone)
		}
	}
	// A certificate is shown as text; whatever is in it is escaped.
	body := b.do("POST", "/objects/certificates", url.Values{"csrf": {csrf}, "action": {"show"}, "name": {"gw1"}}, own).Body.String()
	if !strings.Contains(body, "-----BEGIN CERTIFICATE-----") || strings.Contains(body, "MIIB<x>") {
		t.Fatalf("%s", body)
	}
	api.gone = ""
	if w := b.do("POST", "/objects/cas", url.Values{"action": {"ca-create"}, "name": {"x"}}, own); w.Code != http.StatusForbidden || api.gone != "" {
		t.Fatalf("without the form token: %d", w.Code)
	}
	// The VPN Connection form suggests the names.
	api.conns = []map[string]any{}
	form := b.do("POST", "/vpn/edit", url.Values{"csrf": {csrf}, "new": {"1"}, "name": {"c"}, "local_auth": {"certificate"}, "peer_auth": {"certificate"}, "action": {"refresh"}}, own).Body.String()
	// The three certificate fields are drop-downs of what there is, each
	// from its own page of the Objects tree.
	for _, want := range []string{`<select id="lcert" name="local_cert">`, `<option value="">(select one)</option>`, `<option value="gw1">gw1</option>`,
		`<select id="pca" name="peer_ca">`, `<option value="">(none)</option>`, `<option value="partner-ca">partner-ca</option>`,
		`<select id="pcert" name="peer_cert">`, `<option value="">(none: any certificate of the CA)</option>`, `<option value="branch">branch</option>`} {
		if !strings.Contains(form, want) {
			t.Errorf("the form lacks %q", want)
		}
	}
	if strings.Contains(form, "<datalist id=\"certs\">") || strings.Contains(form, `<option value="branch">branch</option>`+"\n        <option value=\"gw1\"") {
		t.Error("the certificate fields are still free text")
	}
	// A name that is set but no longer there stays in the drop-down, chosen,
	// so that saving the form does not change it silently.
	form = b.do("POST", "/vpn/edit", url.Values{"csrf": {csrf}, "new": {"1"}, "name": {"c"}, "local_auth": {"certificate"}, "peer_auth": {"certificate"},
		"local_cert": {"gone-cert"}, "peer_cert": {"branch"}, "action": {"refresh"}}, own).Body.String()
	if !strings.Contains(form, `<option value="gone-cert" selected>gone-cert</option>`) || !strings.Contains(form, `<option value="branch" selected>branch</option>`) ||
		strings.Contains(form, "(select one)") {
		t.Error("a present value is not kept in its drop-down")
	}
	// With certificates on both sides there is no key to ask for.
	if strings.Contains(form, `name="psk"`) {
		t.Fatal("a pre-shared key field although neither side uses one")
	}
}

// The accounts on System › Users and the page of each user (D382; the
// Accounts page before, D362).
func TestAccountsPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/users", nil, "").Body.String()
	if !strings.Contains(page, "<h1>Users</h1>") || !strings.Contains(page, "bob") || !strings.Contains(page, "logins from 198.51.100.7 refused until") ||
		!strings.Contains(page, "logins from the gateway itself (sudo) refused until") || !strings.Contains(page, "logins from new addresses wait until") || strings.Contains(page, ">locked<") {
		t.Fatalf("%s", page)
	}
	// One cannot delete oneself: no such button on one's own page.
	if own1 := partOf(b.do("GET", "/users/edit?name=alice", nil, "").Body.String(), "data-subpanel", "general"); strings.Contains(own1, `value="delete"`) {
		t.Fatal("a delete button for the account in use")
	}
	if other := partOf(b.do("GET", "/users/edit?name=bob", nil, "").Body.String(), "data-subpanel", "general"); !strings.Contains(other, `value="delete"`) {
		t.Fatal("no delete button for another account")
	}
	b.do("POST", "/users", url.Values{"csrf": {csrf}, "action": {"create"}, "name": {"carol"}, "role": {"admin"}, "password": {"a long enough passphrase"}, "own_password": {"right"}}, own)
	if !strings.Contains(api.gone, `"action":"create"`) || !strings.Contains(api.gone, `"name":"carol"`) {
		t.Fatalf("%s", api.gone)
	}
	// What is a button on the page of the user asks for one's own password
	// in a step of its own (D363).
	for action, what := range map[string]string{"role": "Give bob the role admin", "reset-mfa": "Reset the second factor of bob"} {
		form := url.Values{"csrf": {csrf}, "action": {action}, "role": {"admin"}}
		body := b.do("POST", "/users/edit?name=bob", form, own).Body.String()
		if !strings.Contains(body, "<h2>"+what+"</h2>") || !strings.Contains(body, `name="own_password"`) || strings.Contains(body, "type the password of your account again") {
			t.Fatalf("%s: the password is not asked for: %s", action, body)
		}
		form.Set("own_password", "wrong")
		if body := b.do("POST", "/users/edit?name=bob", form, own).Body.String(); !strings.Contains(body, "<h2>"+what+"</h2>") || !strings.Contains(body, "type the password of your account again") {
			t.Fatalf("%s with a wrong password: %s", action, body)
		}
		form.Set("own_password", "right")
		if body := b.do("POST", "/users/edit?name=bob", form, own).Body.String(); strings.Contains(body, "<h2>"+what+"</h2>") || !strings.Contains(body, `role="status"`) {
			t.Fatalf("%s with the password: %s", action, body)
		}
	}
	// One's own password, on Your Settings.
	if body := b.do("POST", "/settings/password", url.Values{"csrf": {csrf}, "old": {"right"}, "new": {"a brand new passphrase"}, "again": {"something else here"}}, own).Body.String(); !strings.Contains(body, "The two entries of the new password are not the same.") {
		t.Fatalf("%s", body)
	}
	if body := b.do("POST", "/settings/password", url.Values{"csrf": {csrf}, "old": {"wrong"}, "new": {"a brand new passphrase"}, "again": {"a brand new passphrase"}}, own).Body.String(); !strings.Contains(body, "current password is not correct") {
		t.Fatalf("%s", body)
	}
	b.do("POST", "/settings/password", url.Values{"csrf": {csrf}, "old": {"right"}, "new": {"a brand new passphrase"}, "again": {"a brand new passphrase"}}, own)
	if api.gone != "password a brand new passphrase" {
		t.Fatalf("%s", api.gone)
	}
	// Anyone but a superuser has only their own settings.
	api.role = "admin"
	if w := b.do("GET", "/users", nil, ""); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "bob") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	if page = b.do("GET", "/settings", nil, "").Body.String(); !strings.Contains(page, "Your password") {
		t.Fatalf("%s", page)
	}
}

// The SSH keys on the page of each user (D362, D382): every superuser
// with the keys, who has none is said, and adding one takes the password
// again.
func TestSSHKeysOnTheAccountsPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	keysOf := func(name string) string {
		return partOf(b.do("GET", "/users/edit?name="+url.QueryEscape(name)+"&sub=keys", nil, "").Body.String(), "data-subpanel", "keys")
	}
	for name, wants := range map[string][]string{
		"alice":         {"<h2>SSH keys</h2>", "laptop &lt;1&gt;", "SHA256:a96xwy/1mxC", `action="/users/keys?name=alice"`, "ssh-keygen -t ed25519"},
		"gf":            {"<h2>SSH keys</h2>", "no key, so no login over SSH", `action="/users/keys?name=gf"`, "ssh-keygen -t ed25519"},
		"dora@lab.test": {"a Linux account cannot have this name"},
	} {
		keys := keysOf(name)
		for _, want := range wants {
			if !strings.Contains(keys, want) {
				t.Errorf("%s: no %q", name, want)
			}
		}
	}
	if !strings.Contains(b.do("GET", "/users", nil, "").Body.String(), "no password yet") {
		t.Error("no password yet: not said")
	}
	if strings.Contains(keysOf("bob"), `value="add"`) || strings.Contains(keysOf("dora@lab.test"), `value="add"`) {
		t.Error("a key is offered to an account that cannot use one")
	}
	// That sshd takes none of them is said (D366).
	if strings.Contains(keysOf("alice"), "nobody can log in over SSH") {
		t.Error("a problem is said where there is none")
	}
	api.sshProblem = "others may write to / <x>: chmod go-w /"
	if keys := keysOf("alice"); !strings.Contains(keys, "At this time, nobody can log in over SSH with these keys: others may write to / &lt;x&gt;: chmod go-w /") {
		t.Errorf("%s", keys)
	}
	api.sshProblem = ""
	const key = "ssh-ed25519 AAAAC3 me@here"
	add := func(password, text string) string {
		return b.do("POST", "/users/keys?name=gf", url.Values{"csrf": {csrf}, "action": {"add"}, "key": {text}, "key_name": {"my desk"}, "password": {password}}, own).Body.String()
	}
	// What was typed stays, the password does not.
	body := add("wrong", key)
	if !strings.Contains(body, "the password of your account is not correct") || !strings.Contains(body, ">"+key+"</textarea>") || !strings.Contains(body, `value="my desk"`) || strings.Contains(body, "wrong") || !strings.Contains(body, "<h1>User gf</h1>") {
		t.Errorf("%s", body)
	}
	if body := add("right", "hello"); !strings.Contains(body, "this is not a public key") {
		t.Errorf("%s", body)
	}
	if body := add("right", key); !strings.Contains(body, "The key is added") || strings.Contains(body, key) || !strings.Contains(api.gone, `"key_name":"my desk"`) {
		t.Errorf("%s\n%s", api.gone, body)
	}
	if body := b.do("POST", "/users/keys?name=alice", url.Values{"csrf": {csrf}, "action": {"delete"}, "fingerprint": {"SHA256:a96xwy/1mxC"}}, own).Body.String(); !strings.Contains(body, "The key is removed") || !strings.Contains(api.gone, `"fingerprint":"SHA256:a96xwy/1mxC"`) {
		t.Errorf("%s\n%s", api.gone, body)
	}
	if w := b.do("POST", "/users/keys?name=alice", url.Values{"action": {"delete"}}, own); w.Code != http.StatusForbidden {
		t.Errorf("without the form's token: %d", w.Code)
	}
	api.role = "admin"
	if page := b.do("GET", "/users/edit?name=alice&sub=keys", nil, "").Body.String(); strings.Contains(page, "SSH keys") || strings.Contains(page, "SHA256:a96xwy/1mxC") {
		t.Error("shown to an admin")
	}
}

// What real browsers send with a form, which differs from what a script
// sends: the reason the first browser login was refused.
func TestRequestsAsBrowsersSendThem(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		want    int
	}{
		{"a current browser, same site", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "https://gw.example"}, http.StatusSeeOther},
		{"same site, origin withheld by the referrer policy", map[string]string{"Sec-Fetch-Site": "same-origin", "Origin": "null"}, http.StatusSeeOther},
		{"another site", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://evil.example"}, http.StatusForbidden},
		{"another site claiming this origin", map[string]string{"Sec-Fetch-Site": "cross-site", "Origin": "https://gw.example"}, http.StatusForbidden},
		{"a sibling site", map[string]string{"Sec-Fetch-Site": "same-site", "Origin": "https://other.example"}, http.StatusForbidden},
		{"typed into the address bar", map[string]string{"Sec-Fetch-Site": "none"}, http.StatusForbidden},
		{"an old browser, same site", map[string]string{"Origin": "https://gw.example"}, http.StatusSeeOther},
		{"an old browser, origin null but its own referrer", map[string]string{"Origin": "null", "Referer": "https://gw.example/login"}, http.StatusSeeOther},
		{"an old browser, origin null and nothing else", map[string]string{"Origin": "null"}, http.StatusForbidden},
		{"an old browser, another site", map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden},
		{"no headers at all", nil, http.StatusForbidden},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, _, _ := newBrowser(t, true)
			r := httptest.NewRequest("POST", "https://gw.example/login", strings.NewReader(url.Values{"name": {"alice"}, "password": {"right"}}.Encode()))
			r.RemoteAddr = "192.0.2.50:40000"
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			for k, v := range c.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			b.h.ServeHTTP(w, r)
			if w.Code != c.want {
				t.Fatalf("got %d, want %d", w.Code, c.want)
			}
		})
	}
}

func TestSetupPageExplainsAndShowsAQRCode(t *testing.T) {
	b, _, _ := newBrowser(t, false)
	body := b.do("POST", "/login", url.Values{"name": {"alice"}, "password": {"right"}}, own).Body.String()
	for _, want := range []string{"authenticator app", "TOTP", "Code from the app", `<svg class="qr"`, "ABCD EFGH IJKL MNOP", "enter a setup key"} {
		if !strings.Contains(body, want) {
			t.Errorf("the set-up page lacks %q", want)
		}
	}
	// The picture is drawn into the page: no image address, no script, and
	// the key is not in its markup.
	svg := body[strings.Index(body, "<svg"):strings.Index(body, "</svg>")]
	if strings.Contains(svg, "ABCDEFGH") || strings.Contains(svg, "href") || strings.Contains(svg, "script") || !strings.Contains(svg, `d="M`) {
		t.Fatalf("%s", svg[:200])
	}
	if strings.Contains(body, "<img") {
		t.Error("the page fetches an image")
	}
}

func TestQRCodeIsReadable(t *testing.T) {
	out := string(qrSVG("otpauth://totp/Roswell%20VPN%20Gateway:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Roswell+VPN+Gateway&algorithm=SHA1&digits=6&period=30"))
	if !strings.HasPrefix(out, "<svg") || strings.Count(out, "h1v1h-1z") < 300 {
		t.Fatalf("not a QR picture: %d modules", strings.Count(out, "h1v1h-1z"))
	}
	if qrSVG(strings.Repeat("x", 5000)) != "" {
		t.Error("text too long for a QR code must give no picture, not a broken one")
	}
}

func TestNoInlineStylesAnywhere(t *testing.T) {
	// The browser policy forbids styles written into a page, so a style
	// attribute would silently do nothing in a real browser.
	b, api, _ := newBrowser(t, true)
	api.text = "schema_version: 1\n"
	api.conns = []map[string]any{}
	b.in()
	// The login page comes last: opening it ends the session.
	for _, path := range []string{"/status", "/interfaces", "/interfaces/vlan", "/interfaces/edit?label=OUT-0001", "/routing", "/routing/vr?name=VR-01", "/routing/vr?name=VR-01&tab=static", "/routing/bgp?vr=VR-01",
		"/routing/ospf?vr=VR-01", "/routing/vr?name=VR-01&tab=nat", "/routing/vr?name=VR-01&tab=routes",
		"/vpn", "/vpn/edit", "/objects/certificates", "/objects/cas", "/objects/trusted-cas", "/cluster", "/routing-profiles/prefix-lists", "/routing-profiles/route-maps", "/objects/addresses", "/objects/tags", "/objects/addresses?edit=site-b-gw", "/objects/ike-crypto", "/objects/ipsec-crypto", "/objects/ike-crypto/edit", "/objects/ipsec-crypto/edit", "/users", "/users/edit?name=bob", "/settings", "/config", "/changes", "/login"} {
		body := b.do("GET", path, nil, "").Body.String()
		if strings.Contains(body, " style=") || strings.Contains(body, "<style") {
			t.Errorf("%s has an inline style", path)
		}
		if path != "/login" && (!strings.Contains(body, `class="side"`) || !strings.Contains(body, `id="content"`)) {
			t.Errorf("%s is not in the frame", path)
		}
	}
}

func TestCommitBarAndChangesPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	api.text = "schema_version: 1\ninterfaces: []\n"
	csrf := b.in()
	// Nothing waiting: no bar, and the Changes page says so.
	if body := b.do("GET", "/interfaces", nil, "").Body.String(); strings.Contains(body, "commitbar") {
		t.Fatal("a commit bar with nothing to commit")
	}
	if body := b.do("GET", "/changes", nil, "").Body.String(); !strings.Contains(body, "Everything is committed") {
		t.Fatalf("%s", body)
	}
	// Something waiting: the bar is on every page, with its Commit button.
	api.forcePending, api.pending = true, true
	for _, path := range []string{"/status", "/interfaces", "/routing", "/vpn", "/objects/certificates", "/objects/ike-crypto", "/config"} {
		if body := b.do("GET", path, nil, "").Body.String(); !strings.Contains(body, "Changes are waiting") || !strings.Contains(body, `action="/commit"`) {
			t.Errorf("%s has no commit bar", path)
		}
	}
	// The Changes page shows what differs and has no bar of its own.
	body := b.do("GET", "/changes", nil, "").Body.String()
	if !strings.Contains(body, "<h2>Pending changes</h2>") || strings.Contains(body, "commitbar") || !strings.Contains(body, `action="/discard"`) {
		t.Fatalf("%s", body)
	}
	api.forcePending, api.pending = false, false
	if body := b.do("POST", "/discard", url.Values{"csrf": {csrf}}, own).Body.String(); !strings.Contains(body, "discarded") {
		t.Fatalf("%s", body)
	}
	if w := b.do("POST", "/discard", url.Values{}, own); w.Code != http.StatusForbidden {
		t.Fatalf("discard without the form token: %d", w.Code)
	}
}

func TestDiff(t *testing.T) {
	before := "a\nb\nc\nd\ne\nf\ng\nh\ni\nj\n"
	after := "a\nb\nc\nd\nE\nf\ng\nh\ni\nj\nk\n"
	var got []string
	for _, l := range diff(before, after) {
		got = append(got, l.Mark+l.Text)
	}
	want := " b, c, d,-e,+E, f, g, h, i, j,+k"
	if strings.Join(got, ",") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, ","), want)
	}
	if len(diff("same\n", "same\n")) != 0 {
		t.Fatal("no change gave lines")
	}
	// Far-apart changes are separated by a mark, not by every line between.
	var long []string
	for i := 0; i < 40; i++ {
		long = append(long, "line")
	}
	d := diff("x\n"+strings.Join(long, "\n")+"\ny\n", "X\n"+strings.Join(long, "\n")+"\nY\n")
	if len(d) > 14 {
		t.Fatalf("%d lines shown for two small changes", len(d))
	}
}

func TestHelpers(t *testing.T) {
	for n, want := range map[uint64]string{0: "0", 512: "512 B", 1536: "1.5 KB", 5 << 20: "5.0 MB", 3 << 30: "3.0 GB"} {
		if got := bytesText(n); got != want {
			t.Errorf("%d: %q", n, got)
		}
	}
	if c := labelChoices(4); len(c) != 8 || c[0] != "OUT-0001" || c[4] != "IN-0001" {
		t.Errorf("%v", c)
	}
	if where("VR-OUT-0001") != "outside (VR-OUT-0001)" || where("default") != "management network" || where("VR-07") != "in VR-07" {
		t.Error("where")
	}
}

// The admin networks, which say who can reach the web interface and SSH,
// are a tab of Management (D391): before, they were the one setting of the
// page Packet filter. The rules that are in force are a page to read, with
// the tools of Troubleshooting.
func TestAdminNetworksAreATabOfManagement(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/management/admin-networks", nil, "").Body.String()
	for _, want := range []string{"<h1>Management</h1>", `<a href="/management/admin-networks" aria-current="page">Admin Networks</a>`, `<form method="post" action="/management/admin-networks">`,
		`name="networks"`, "You are connected from", `<a href="/filter">Active Filter Rules</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the tab Admin Networks lacks %q", want)
		}
	}
	// The tab stands after IP Address, and the Services of an interface lead to it.
	names := b.do("GET", "/management/names", nil, "").Body.String()
	if i, j := strings.Index(names, `href="/management/address"`), strings.Index(names, `href="/management/admin-networks"`); i < 0 || j < i || j > strings.Index(names, `href="/management/routes"`) {
		t.Error("the tab Admin Networks is not after IP Address")
	}
	if strings.Contains(names, `<svg class="icon"><use href="#i-lock"/></svg>Packet filter</a>`) {
		t.Error("the menu still has the entry Packet filter")
	}
	// The rules that are in force: a page to read, beside the tools.
	rules := b.do("GET", "/filter", nil, "").Body.String()
	for _, want := range []string{"<h1>Active Filter Rules</h1>", "Management interface", "Web interface and SSH, from &lt;any&gt; address", "1\u00a0234\u00a0567", "2.0 KB",
		"tcp dport { 22, 443 } accept", `iifname &#34;lo&#34; accept`, `<a href="/filter" aria-current="page">Active Filter Rules</a>`, `<a href="/troubleshooting/ping">Ping</a>`,
		`<a href="/management/admin-networks">Admin Networks</a>`} {
		if !strings.Contains(rules, want) {
			t.Errorf("the page of the active rules lacks %q", want)
		}
	}
	if strings.Contains(rules, `name="networks"`) || strings.Contains(rules, "<form method=\"post\" action=\"/filter\"") {
		t.Error("the page of the active rules has a form")
	}
	if tools := b.do("GET", "/troubleshooting/ping", nil, "").Body.String(); !strings.Contains(tools, `<a href="/filter">Active Filter Rules</a>`) {
		t.Error("Troubleshooting has no tab Active Filter Rules")
	}
	// Saving goes to the candidate, split on lines, commas and spaces.
	body = b.do("POST", "/management/admin-networks", url.Values{"csrf": {csrf}, "networks": {"172.30.0.0/16\r\n192.0.2.0/24, 2001:db8::/32"}}, own).Body.String()
	if len(api.nets) != 3 || api.nets[2] != "2001:db8::/32" || !strings.Contains(body, "The change is saved.") || !strings.Contains(body, "These networks are not active yet") ||
		!strings.Contains(body, `aria-current="page">Admin Networks</a>`) {
		t.Fatalf("%v\n%s", api.nets, body)
	}
	// The test browser's own address (192.0.2.1 by httptest) is in them: no warning.
	if strings.Contains(body, "Your own address is not in these networks") {
		t.Error("warned although the client is inside")
	}
	body = b.do("POST", "/management/admin-networks", url.Values{"csrf": {csrf}, "networks": {"10.99.0.0/16"}}, own).Body.String()
	if !strings.Contains(body, "Your own address is not in these networks") {
		t.Error("no warning although the client is outside the networks")
	}
	// A problem is shown and nothing is called saved.
	body = b.do("POST", "/management/admin-networks", url.Values{"csrf": {csrf}, "networks": {"bad"}}, own).Body.String()
	if !strings.Contains(body, "is not a network") || strings.Contains(body, "The change is saved.") {
		t.Fatalf("%s", body)
	}
	if w := b.do("POST", "/management/admin-networks", url.Values{"networks": {"10.0.0.0/8"}}, own); w.Code != http.StatusForbidden {
		t.Fatalf("without the form token: %d", w.Code)
	}
	// A form of the page of before, still open in a browser, saves too.
	api.nets = nil
	if body = b.do("POST", "/filter", url.Values{"csrf": {csrf}, "networks": {"172.30.0.0/16"}}, own).Body.String(); len(api.nets) != 1 || !strings.Contains(body, "The change is saved.") {
		t.Errorf("a save from the page of before: %v", api.nets)
	}
}

func TestCommitOnTrial(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	api.trial, api.pending = true, true
	// The commit's answer closes the connection, so that the next request
	// comes over a new one.
	w := b.do("POST", "/commit", url.Values{"csrf": {csrf}}, own)
	if w.Header().Get("Connection") != "close" {
		t.Error("the connection stays open after a commit on trial")
	}
	// Every page asks for the confirmation.
	for _, path := range []string{"/status", "/vpn", "/changes", "/filter"} {
		if body := b.do("GET", path, nil, "").Body.String(); !strings.Contains(body, "Confirm that you can still reach the gateway") ||
			!strings.Contains(body, `action="/confirm"`) || !strings.Contains(body, "14:30:00") || !strings.Contains(body, "5 minutes") {
			t.Errorf("%s does not ask for the confirmation", path)
		}
	}
	// Over a connection older than the commit: refused, and closed.
	api.trialSince = time.Now().Add(time.Hour).UnixNano()
	w = b.do("POST", "/confirm", url.Values{"csrf": {csrf}}, own)
	if body := w.Body.String(); !strings.Contains(body, "The commit is not confirmed yet") || w.Header().Get("Connection") != "close" || api.confirmLeft == 0 {
		t.Fatalf("an old connection confirmed: %s", body)
	}
	// Over a new one: kept, and the bar is gone.
	api.trialSince = 0
	if body := b.do("POST", "/confirm", url.Values{"csrf": {csrf}}, own).Body.String(); !strings.Contains(body, "The commit is confirmed. The change stays.") ||
		strings.Contains(body, "Confirm that you can still reach") {
		t.Fatalf("%s", body)
	}
	if api.confirmSince <= 0 {
		t.Error("the confirmation did not say when its connection began")
	}
	if w := b.do("POST", "/confirm", url.Values{}, own); w.Code != http.StatusForbidden {
		t.Fatalf("confirm without the form token: %d", w.Code)
	}
	// A normal commit keeps the connection.
	api.trial = false
	if w := b.do("POST", "/commit", url.Values{"csrf": {csrf}}, own); w.Header().Get("Connection") != "" {
		t.Error("an ordinary commit closes the connection")
	}
}

func TestConnSince(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	if !connSince(r).Before(time.Unix(2, 0)) {
		t.Error("a connection without a start time must count as older than any commit")
	}
	before := time.Now()
	r = r.WithContext(ConnContext(r.Context(), nil))
	if got := connSince(r); got.Before(before) || got.After(time.Now()) {
		t.Errorf("start time %v", got)
	}
}

// TestVirtualRouterTabsShowTheirContentOnce: each tab of a Virtual Router
// shows its own content one time. The tab bar has one link for each tab,
// and no part of the tab bar comes after it (vr.html held a block twice).
func TestVirtualRouterTabsShowTheirContentOnce(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	own := map[string][]string{
		"general": {"<h2>Interfaces</h2>", "<h2>Loopbacks</h2>", `value="vr-delete"`},
		"static":  {"<th>Destination</th><th>Next hop</th>", `value="route-add"`, `<summary class="addbutton">Add Route</summary>`},
		"nat":     {"<th>Rule</th><th>VPN Connection</th>", "open its VPN Connection. Then go to the NAT tab"},
		"routes":  {"Where does an address go?", `value="routes"`},
		"tags":    {`value="vr-tags"`, `name="tab" value="tags"`},
	}
	links := []string{`href="/routing/bgp?vr=VR-01"`, `href="/routing/ospf?vr=VR-01"`}
	for _, name := range []string{"general", "static", "nat", "routes", "tags"} {
		links = append(links, `href="/routing/vr?name=VR-01&amp;tab=`+name+`"`)
	}
	for tab, wants := range own {
		body := b.do("GET", "/routing/vr?name=VR-01&tab="+tab, nil, "").Body.String()
		for _, want := range wants {
			if n := strings.Count(body, want); n != 1 {
				t.Errorf("tab %s: %q is on the page %d times, not 1", tab, want, n)
			}
		}
		for _, link := range links {
			if n := strings.Count(body, link); n != 1 {
				t.Errorf("tab %s: the link %q is on the page %d times, not 1", tab, link, n)
			}
		}
		start := strings.Index(body, `<nav class="tabs"`)
		if start < 0 {
			t.Errorf("tab %s: the page has no tab bar", tab)
			continue
		}
		end := strings.Index(body[start:], "</nav>")
		if end < 0 {
			t.Errorf("tab %s: the tab bar has no end", tab)
			continue
		}
		bar, rest := body[start:start+end], body[start+end+len("</nav>"):]
		if !strings.Contains(bar, `tab=`+tab+`" aria-current="page"`) {
			t.Errorf("tab %s: the tab bar does not mark the open tab", tab)
		}
		for _, stray := range []string{`aria-current="page"`, "</nav>", "Routing Table</a>", ">NAT"} {
			if strings.Contains(rest, stray) {
				t.Errorf("tab %s: %q is on the page below the tab bar", tab, stray)
			}
		}
	}
}

func TestNATRulesOnTheVirtualRoutersPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	// The Virtual Router shows every NAT rule on its tunnels, each with the
	// VPN Connection it belongs to; rules are made and changed there.
	body := b.do("GET", "/routing/vr?name=VR-01&tab=nat", nil, "").Body.String()
	for _, want := range []string{"hidden behind the one address <code>169.254.1.1</code>", "keeps connection state",
		"The peer's <code>10.1.0.0/24</code> is seen here as <code>172.16.2.0/24</code>", `<a href="/vpn/edit?name=site-b&amp;tab=nat">site-b</a>`,
		"open its VPN Connection. Then go to the NAT tab",
		// the warning D45 asks for, wherever a port rule is shown
		"must leave and come back through this gateway"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(body, `value="nat-add"`) || strings.Contains(body, `value="nat-delete"`) || strings.Contains(body, "Rules without a VPN Connection") {
		t.Error("the Virtual Router still changes NAT rules, or shows left-over rules where there are none")
	}
	// A rule of before, on an interface that is no VPN's tunnel, is shown
	// apart and can only be removed.
	api.legacyNAT = []map[string]any{{"name": "old-lan", "type": "static", "interface": "IN-0001", "side": "local", "real": "10.60.0.0/24", "seen_as": "10.61.0.0/24"},
		{"name": "old-two", "type": "static", "interface": "TUN-0002", "side": "local", "real": "10.70.0.0/24", "seen_as": "10.71.0.0/24"}}
	body = b.do("GET", "/routing/vr?name=VR-01&tab=nat", nil, "").Body.String()
	if !strings.Contains(body, "Rules without a VPN Connection") || !strings.Contains(body, "<strong>old-lan</strong>") || !strings.Contains(body, `value="nat-delete"`) {
		t.Error("left-over rules are not shown with a way to remove them")
	}
	b.do("POST", "/routing", url.Values{"csrf": {csrf}, "action": {"nat-delete"}, "vr": {"VR-01"}, "index": {"0"}}, own)
	if !strings.Contains(api.gone, "PUT /api/v1/virtual-routers/VR-01") || strings.Contains(api.gone, `"name":"old-lan"`) || !strings.Contains(api.gone, `"name":"old-two"`) ||
		!strings.Contains(api.gone, `"destination":"10.9.0.0/16"`) {
		t.Fatalf("sent: %s", api.gone)
	}
	if body := b.do("POST", "/routing", url.Values{"csrf": {csrf}, "action": {"nat-delete"}, "vr": {"VR-01"}, "index": {"7"}}, own).Body.String(); !strings.Contains(body, "not in the configuration now") {
		t.Fatal("deleting a rule that is not there was accepted")
	}
	// Adding a rule from the Virtual Router is gone.
	if w := b.do("POST", "/routing", url.Values{"csrf": {csrf}, "action": {"nat-add"}, "vr": {"VR-01"}, "name": {"x"}}, own); w.Code != http.StatusBadRequest {
		t.Errorf("nat-add on the Virtual Router: %d", w.Code)
	}
}

func TestNATTabOfAVPNConnection(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	api.conns = []map[string]any{{"name": "site-b", "enabled": true, "peer_address": "192.0.2.3", "outside_interface": "OUT-0001", "local_address": "192.0.2.1",
		"local_auth": "psk", "peer_auth": "psk", "psk": "********", "tunnel_interface": "TUN-0001", "ike_profile": "p1-default", "ipsec_profile": "p2-default",
		"proxy_id_family": "ipv4", "proxy_id_local": []string{}, "proxy_id_remote": []string{}, "negotiation": "initiate",
		"nat": []map[string]any{{"name": "ours", "type": "static", "side": "local", "real": "10.1.0.0/24", "seen_as": "172.16.1.0/24"},
			{"name": "hide", "type": "port", "side": "local", "real": "10.50.0.0/16", "seen_as": "169.254.1.1"}}}}
	body := b.do("GET", "/vpn/edit?name=site-b&tab=nat", nil, "").Body.String()
	for _, want := range []string{`data-tab="nat" formnovalidate aria-current="page">NAT <span class="count">2</span></button>`, `<div class="panel" data-panel="nat">`,
		`name="nat_name" type="text" value="ours"`, `name="nat_real" type="text" value="10.1.0.0/24"`, `name="nat_seen_as" type="text" value="172.16.1.0/24"`,
		`<option value="port" selected>`, `name="nat_remove" value="1"`, `<span class="chip plain tun">TUN-0001</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the NAT tab lacks %q", want)
		}
	}
	// Two rules and two spare rows; a spare row has nothing to remove.
	if strings.Count(body, `name="nat_name"`) != 4 || strings.Count(body, `name="nat_remove"`) != 2 {
		t.Errorf("rows: %d, of which %d can be removed", strings.Count(body, `name="nat_name"`), strings.Count(body, `name="nat_remove"`))
	}
	form := func() url.Values {
		return url.Values{"csrf": {csrf}, "action": {"save"}, "name": {"site-b"}, "tab": {"nat"}, "peer_addresses": {"192.0.2.3"}, "enabled": {"1"}, "outside_interface": {"OUT-0001"},
			"local_address": {"192.0.2.1"}, "tunnel_interface": {"TUN-0001"}, "local_auth": {"psk"}, "peer_auth": {"psk"}, "ike_profile": {"p1-default"}, "ipsec_profile": {"p2-default"},
			"proxy_id_family": {"ipv4"}, "negotiation": {"initiate"},
			"nat_name": {"ours", "hide", "theirs", ""}, "nat_kind": {"static-local", "port", "static-peer", "static-local"},
			"nat_real": {"10.1.0.0/24", "10.50.0.0/16", "10.9.0.0/24", ""}, "nat_seen_as": {"172.16.1.0/24", "169.254.1.1", " 172.16.9.0/24 ", ""}}
	}
	// A new rule in a spare row is added; the empty spare row is nothing.
	if w := b.do("POST", "/vpn/edit", form(), own); w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	nat, _ := api.put["nat"].([]any)
	if len(nat) != 3 {
		t.Fatalf("sent %v", api.put["nat"])
	}
	if third := nat[2].(map[string]any); third["name"] != "theirs" || third["type"] != "static" || third["side"] != "peer" || third["seen_as"] != "172.16.9.0/24" {
		t.Errorf("the new rule: %v", third)
	}
	if second := nat[1].(map[string]any); second["type"] != "port" || second["side"] != "local" {
		t.Errorf("the port rule: %v", second)
	}
	// A rule ticked for removal goes; the others stay.
	f := form()
	f["nat_remove"] = []string{"0"}
	b.do("POST", "/vpn/edit", f, own)
	if nat, _ := api.put["nat"].([]any); len(nat) != 2 || nat[0].(map[string]any)["name"] != "hide" {
		t.Errorf("after removing the first: %v", api.put["nat"])
	}
	// Changing another tab keeps the rules.
	f = form()
	f.Set("tab", "general")
	f.Set("comment", "changed")
	b.do("POST", "/vpn/edit", f, own)
	if nat, _ := api.put["nat"].([]any); len(nat) != 3 || api.put["comment"] != "changed" {
		t.Errorf("a change elsewhere lost the rules: %v", api.put)
	}
}

func TestBGPOnThePages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	// The overview lists the neighbors with their state.
	body := b.do("GET", "/status?tab=bgp", nil, "").Body.String()
	for _, want := range []string{"BGP neighbors", "<code>169.254.1.2</code>", "AWS &lt;1&gt;", "00:12:01", "BGP neighbors up", `<span class="state connecting">connecting</span> <span class="muted small">Active</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the overview lacks %q", want)
		}
	}
	// BGP has a page of its own (D211). Its first tab lists every neighbor
	// with its live state and its route maps; a neighbor that is only in
	// the candidate says so.
	if w := b.do("GET", "/routing/vr?name=VR-01&tab=bgp", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing/bgp?vr=VR-01" {
		t.Errorf("the old address of the BGP tab: %d %s", w.Code, w.Header().Get("Location"))
	}
	body = b.do("GET", "/routing/bgp?vr=VR-01", nil, "").Body.String()
	for _, want := range []string{"<h1>BGP of VR-01</h1>", `<span class="state up">enabled</span>`, "AS 65001", "router ID 10.255.0.1", `<span class="state up">up</span>`, "not committed yet",
		`<span class="chip plain">BFD</span>`, `<span class="chip plain">password</span>`, "<th>Route map in</th><th>Route map out</th>",
		`<a href="/routing/bgp/neighbor?vr=VR-01&amp;index=0"><strong><code>169.254.1.2</code></strong></a>`, `<td><span class="chip plain">FROM-PEER</span> </td>`,
		`href="/routing/bgp/neighbor?vr=VR-01&amp;new=1">Add neighbor</a>`, `<input type="checkbox" name="enabled" value="1" checked data-submit><span><strong>Administrative State</strong></span>`, `name="action" value="switch"`,
		`<a class="chip plain" href="/routing-profiles/bgp-peer-profile?name=AWS">AWS</a>`, "<th>Peer profile</th>", `tab=networks">Network <span class="count">1</span></a>`, `tab=redistribution">Redistribution <span class="count">1</span></a>`, `tab=settings">Settings</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the BGP page lacks %q", want)
		}
	}
	// The settings: a tab for each part, with every setting of the table.
	body = b.do("GET", "/routing/bgp?vr=VR-01&tab=settings", nil, "").Body.String()
	for _, want := range []string{`name="enabled" value="1" checked`, `value="65001"`, ">Graceful Restart</button>", ">Best Path</button>", ">Policy and Safety</button>", `name="stale_path_time"`, `name="max_paths"`, "Remove BGP",
		`name="o.bestpath_compare_routerid"`, `name="i4.distance_external"`, `name="i6.dampening"`, `name="o.confederation_identifier"`, `<div class="dep" data-when="o.confederation_identifier">`,
		`<legend><svg class="icon" aria-hidden="true"><use href="#i-routers"/></svg>Administrative Distance · IPv6</legend>`, `<option value="">Default</option><option value="on">Enabled</option><option value="off">Disabled</option>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the settings lack %q", want)
		}
	}
	body = b.do("GET", "/routing/bgp?vr=VR-01&tab=redistribution", nil, "").Body.String()
	for _, want := range []string{`name="redistribute_static" value="1" checked`,
		// BGP can announce OSPF's routes, because this Virtual Router has OSPF
		`name="redistribute_ospf"`, `name="metric_static"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the Redistribution tab lacks %q", want)
		}
	}
	if strings.Contains(body, `name="redistribute_connected" value="1" checked`) {
		t.Error("connected is ticked although it is not redistributed")
	}
	post := func(v url.Values) string {
		v.Set("csrf", csrf)
		v.Set("vr", "VR-01")
		return b.do("POST", "/routing", v, own).Body.String()
	}
	to := func(path string) func(v url.Values) string {
		return func(v url.Values) string {
			v.Set("csrf", csrf)
			v.Set("vr", "VR-01")
			return b.do("POST", path, v, own).Body.String()
		}
	}
	set, nb, entry := to("/routing/bgp"), to("/routing/bgp/neighbor"), to("/routing/bgp/entry")
	lacks := func(what string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(api.gone, want) {
				t.Errorf("%s: sent lacks %s:\n%s", what, want, api.gone)
			}
		}
	}
	// Saving the settings keeps the neighbors, the networks and what is
	// redistributed; the placeholder for a password goes back as it came.
	set(url.Values{"form": {"settings"}, "action": {"save"}, "enabled": {"1"}, "asn": {"65010"}, "router_id": {""},
		"keepalive": {"10"}, "hold": {"30"}, "graceful_restart": {"full"}, "restart_time": {"90"}, "max_paths": {"2"}, "deterministic_med": {"1"},
		"o.bestpath_compare_routerid": {"1"}, "o.log_neighbor_changes": {"off"}, "o.minimum_holdtime": {"9"},
		"i4.distance_external": {"20"}, "i4.distance_internal": {"200"}, "i4.distance_local": {"200"}})
	lacks("settings", `"bgp":{"enabled":true,"asn":65010`, `"networks":[{"prefix":"10.201.20.0/24","enabled":true`, `"redistribute":["static"]`, `"address":"169.254.1.2"`, `"password":"********"`, `"name":"hide"`, `"destination":"10.9.0.0/16"`,
		`"keepalive":10,"hold":30,"graceful_restart":"full","restart_time":90`, `"max_paths":2`, `"deterministic_med":true`,
		`"options":{"bestpath_compare_routerid":true,"log_neighbor_changes":"off","minimum_holdtime":"9"}`, `"ipv4":{"distance_external":"20","distance_internal":"200","distance_local":"200"}`)
	// A tab button shows another part and sends nothing; what was typed stays.
	api.gone = ""
	if body := set(url.Values{"form": {"settings"}, "action": {"tab-restart"}, "asn": {"65077"}, "restart_time": {"45"}}); api.gone != "" || !strings.Contains(body, `<div class="panel" data-panel="restart">`) ||
		!strings.Contains(body, `value="45"`) || !strings.Contains(body, `value="65077"`) {
		t.Errorf("a tab button: sent %q", api.gone)
	}
	// Redistribution is a form of its own and leaves the settings alone.
	set(url.Values{"form": {"redistribution"}, "action": {"save"}, "redistribute_connected": {"1"}, "map_connected": {"FROM-PEER"}, "metric_connected": {"50"}, "map_static": {"TO-PEER"}, "i4.import_vrf": {"VR-02"}})
	// Nothing imports another Virtual Router's routes (D257): not offered, and not taken when sent.
	if strings.Contains(body, "import_vrf") || strings.Contains(api.gone, "import_vrf") {
		t.Error("the import of another Virtual Router's routes is offered or saved")
	}
	lacks("redistribution", `"bgp":{"enabled":true,"asn":65001`, `"redistribute":["connected"],"redistribute_route_maps":{"connected":"FROM-PEER"},"redistribute_metrics":{"connected":50}`)
	// BGP is switched off and on from the list, and nothing else changes
	// (D210); saved without the Enabled tick, it is off too.
	set(url.Values{"action": {"disable"}})
	lacks("disable", `"bgp":{"enabled":false,"asn":65001,"router_id":"10.255.0.1"`, `"address":"169.254.1.6"`, `"redistribute":["static"]`)
	set(url.Values{"action": {"enable"}})
	lacks("enable", `"bgp":{"enabled":true,"asn":65001`)
	set(url.Values{"form": {"settings"}, "action": {"save"}, "asn": {""}})
	lacks("switched off", `"bgp":{"enabled":false,"asn":0`)
	// A neighbor has a page of its own, with a tab for each family.
	body = b.do("GET", "/routing/bgp/neighbor?vr=VR-01&new=1", nil, "").Body.String()
	for _, want := range []string{"<h1>Add BGP neighbor</h1>", `data-tab="ipv4"`, `data-tab="capabilities"`, `name="v4.route_map_in"`, `name="v4.allow_as_in"`, `name="v6.activate"`, `name="connect_retry"`, `name="enabled" value="1" checked`,
		`name="o.ttl_security_hops"`, `<select id="pg" name="peer_profile"><option value="">none</option><option>AWS</option></select>`, `<option value="profile:FAST">On, with the BFD profile FAST</option>`, `name="v4.max_prefix_threshold"`, `<div class="dep" data-when="v4.max_prefix">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of a new neighbor lacks %q", want)
		}
	}
	// Every neighbor is named by its address: no neighbor by interface (D217).
	if strings.Contains(body, `name="interface"`) || strings.Contains(body, "unnumbered") || strings.Contains(body, "v6only") {
		t.Error("a neighbor by interface is still offered")
	}
	nb(url.Values{"action": {"save"}, "new": {"1"}, "address": {"169.254.1.10"}, "remote_as": {"65020"}, "enabled": {"1"}, "bfd": {"1"}, "password": {"pw"}, "update_source": {"LO-0001"}, "multihop": {"2"},
		"connect_retry": {"15"}, "passive": {"1"}, "graceful_restart": {"helper"}, "local_as": {"65099"}, "o.port": {"1179"},
		"v4.activate": {"1"}, "v4.route_map_in": {"FROM-PEER"}, "v4.max_prefix": {"50"}, "v4.next_hop_self": {"on"}, "v4.weight": {"200"}})
	lacks("neighbor", `{"address":"169.254.1.10","peer_profile":"","remote_as":65020,"description":"","enabled":true,"bfd":true,"password":"pw","multihop":2,"update_source":"LO-0001"`,
		`"connect_retry":15`, `"passive":true,"graceful_restart":"helper","local_as":65099`, `"options":{"port":"1179"}`,
		`"ipv4":{"activate":true,"max_prefix":"50","next_hop_self":"on","route_map_in":"FROM-PEER","weight":"200"}`, `"address":"169.254.1.6"`)
	// Saved without the Enabled tick, a neighbor is switched off; its
	// password stays when the box is left empty.
	nb(url.Values{"action": {"save"}, "index": {"0"}, "address": {"169.254.1.2"}, "remote_as": {"64512"}, "v4.activate": {"1"}})
	lacks("switch off", `{"address":"169.254.1.2","peer_profile":"","remote_as":64512,"description":"","enabled":false,"bfd":false,"password":"********"`, `"address":"169.254.1.6"`)
	nb(url.Values{"action": {"delete"}, "index": {"0"}})
	if strings.Contains(api.gone, `"address":"169.254.1.2"`) || !strings.Contains(api.gone, `"address":"169.254.1.6"`) {
		t.Errorf("delete: sent %s", api.gone)
	}
	// A network and an aggregate each have a small page. There are no
	// dynamic neighbors (D213) and no peer groups inside BGP (D214).
	if body := b.do("GET", "/routing/bgp?vr=VR-01", nil, "").Body.String(); strings.Contains(body, "Peer Groups") || strings.Contains(body, "Dynamic") {
		t.Error("peer groups or dynamic neighbors are still on the BGP page")
	}
	body = b.do("GET", "/routing/bgp/entry?vr=VR-01&kind=aggregate&new=1", nil, "").Body.String()
	for _, want := range []string{"<h1>Add aggregate</h1>", `name="o.summary_only"`, `name="o.suppress_map"`, `name="enabled" value="1" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of a new aggregate lacks %q", want)
		}
	}
	entry(url.Values{"action": {"save"}, "kind": {"aggregate"}, "new": {"1"}, "prefix": {"10.0.0.0/8"}, "enabled": {"1"}, "o.summary_only": {"1"}})
	lacks("aggregate", `"aggregates":[{"prefix":"10.0.0.0/8","enabled":true,"options":{"summary_only":true}}]`)
	entry(url.Values{"action": {"save"}, "kind": {"network"}, "index": {"0"}, "prefix": {"10.201.20.0/255.255.255.0"}, "o.backdoor": {"1"}})
	lacks("network", `"networks":[{"prefix":"10.201.20.0/24","enabled":false,"options":{"backdoor":true}}]`)
	if body := b.do("GET", "/routing/bgp?vr=VR-01&tab=networks", nil, "").Body.String(); !strings.Contains(body, `<a href="/routing/bgp/entry?vr=VR-01&amp;kind=network&amp;index=0"><strong><code>10.201.20.0/24</code></strong></a>`) ||
		strings.Contains(body, "Add aggregate") || !strings.Contains(body, `sub=announce" aria-current="page">Announce <span class="count">1</span>`) {
		t.Error("the Announce sub tab does not list the network, or shows the aggregates too")
	}
	// Network has three parts (D256): Announce, Aggregates, Detail Routes.
	if body := b.do("GET", "/routing/bgp?vr=VR-01&tab=networks&sub=aggregates", nil, "").Body.String(); !strings.Contains(body, "Add aggregate") || strings.Contains(body, "Add network") {
		t.Error("the Aggregates sub tab does not offer an aggregate, or shows the networks too")
	}
	detail := b.do("GET", "/routing/bgp?vr=VR-01&tab=networks&sub=detail", nil, "").Body.String()
	for _, want := range []string{"<h2>Detail Routes</h2>", "<code>10.214.0.0/24</code>", "65009",
		// what the routing daemon left out is shown at its default, and marked
		`<td class="num">100 <span class="muted small">default</span></td>`, `<td class="num">0 <span class="muted small">default</span></td>`,
		// what it gave is shown as given
		`<td class="num">150</td>`, `<td class="num">200</td>`, `<span class="muted small">large</span> 65001:1:1`, `<span class="state up">best</span>`, "First path received"} {
		if !strings.Contains(detail, want) {
			t.Errorf("the Detail Routes sub tab lacks %q", want)
		}
	}
	// Adding a route does not lose BGP.
	post(url.Values{"action": {"route-add"}, "destination": {"10.7.0.0/16"}, "next_hop": {"discard"}})
	if !strings.Contains(api.gone, `"asn":65001`) || !strings.Contains(api.gone, `"password":"********"`) {
		t.Errorf("a route change dropped BGP: %s", api.gone)
	}
	set(url.Values{"action": {"remove"}})
	if !strings.Contains(api.gone, `"bgp":null`) {
		t.Errorf("remove: sent %s", api.gone)
	}
}

// BGP Peer Profiles and BFD Profiles are items of Routing Profiles (D214).
func TestPeerAndBFDProfiles(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/routing-profiles/bgp-peer-profiles", nil, "").Body.String()
	for _, want := range []string{"<h1>BGP Peer Profiles</h1>", `<a href="/routing-profiles/bgp-peer-profile?name=AWS"><strong>AWS</strong></a>`, "<td>64512</td>", `<div class="small">VR-01: BGP neighbor 169.254.1.6</div>`,
		`<span class="chip plain">password</span>`, "both tunnels", `href="/routing-profiles/bgp-peer-profile?new=1">Add BGP Peer Profile</a>`,
		`href="/routing-profiles/bgp-peer-profiles" aria-current="page">BGP Peer Profiles</a>`, `href="/routing-profiles/bfd-profiles">BFD Profiles</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the list of BGP peer profiles lacks %q", want)
		}
	}
	// A profile has the page of a neighbor, without what belongs to one
	// neighbor or one Virtual Router.
	body = b.do("GET", "/routing-profiles/bgp-peer-profile?name=AWS&tab=ipv4", nil, "").Body.String()
	for _, want := range []string{"<h1>BGP peer profile AWS</h1>", `name="v4.activate" value="1" checked`, `name="v4.max_prefix" type="text" spellcheck="false" inputmode="numeric" placeholder="no limit" value="100"`,
		`name="v4.route_reflector_client"`, `action="/routing-profiles/bgp-peer-profile"`, "Used by: VR-01: BGP neighbor 169.254.1.6.", `name="bfd_choice"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of the profile lacks %q", want)
		}
	}
	for _, not := range []string{`name="address"`, `name="update_source"`, `name="peer_profile"`} {
		if strings.Contains(body, not) {
			t.Errorf("the page of the profile has %q", not)
		}
	}
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", path, v, own)
	}
	// Saved: the password stays as the placeholder, to be kept.
	if w := post("/routing-profiles/bgp-peer-profile", url.Values{"action": {"save"}, "name": {"AWS"}, "comment": {"changed"}, "remote_as": {"64512"}, "enabled": {"1"}, "bfd": {"1"}, "o.bfd_profile": {"FAST"},
		"v4.activate": {"1"}, "v4.send_community": {"none"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing-profiles/bgp-peer-profiles?done=saved" ||
		!strings.HasPrefix(api.gone, `PUT /api/v1/bgp-peer-profiles/AWS {"name":"AWS","comment":"changed","remote_as":64512,"description":"","enabled":true,"bfd":true,"password":"********"`) ||
		!strings.Contains(api.gone, `"options":{"bfd_profile":"FAST"},"ipv4":{"activate":true,"send_community":"none"}`) {
		t.Errorf("save: %d %s", w.Code, api.gone)
	}
	if w := post("/routing-profiles/bgp-peer-profile", url.Values{"action": {"save"}, "new": {"1"}, "name": {"AWS"}}); !strings.Contains(w.Body.String(), "There is a BGP peer profile of that name already.") {
		t.Error("a second profile of one name passed")
	}
	if post("/routing-profiles/bgp-peer-profile", url.Values{"action": {"delete"}, "name": {"AWS"}}); !strings.HasPrefix(api.gone, "DELETE /api/v1/bgp-peer-profiles/AWS") {
		t.Errorf("delete: %s", api.gone)
	}
	// BFD profiles.
	body = b.do("GET", "/routing-profiles/bfd-profiles", nil, "").Body.String()
	for _, want := range []string{"<h1>BFD Profiles</h1>", `<a href="/routing-profiles/bfd-profile?name=FAST"><strong>FAST</strong></a>`, "Detect Multiplier 3 · Receive Interval 100", `<div class="small">BGP peer profile AWS</div>`, "Add BFD Profile"} {
		if !strings.Contains(body, want) {
			t.Errorf("the list of BFD profiles lacks %q", want)
		}
	}
	body = b.do("GET", "/routing-profiles/bfd-profile?name=FAST", nil, "").Body.String()
	for _, want := range []string{"<h1>BFD profile FAST</h1>", `name="o.detect_multiplier" type="text" spellcheck="false" inputmode="numeric" placeholder="3" value="3"`, `name="o.echo_mode"`,
		`<div class="dep" data-when="o.echo_mode">`, `name="o.minimum_ttl"`, "Used by: BGP peer profile AWS."} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of the BFD profile lacks %q", want)
		}
	}
	// A built-in profile is marked in the list, is shown and cannot be
	// changed; it can be copied.
	if list := b.do("GET", "/routing-profiles/bfd-profiles", nil, "").Body.String(); !strings.Contains(list, `<strong>Palo-Alto</strong></a> <span class="chip plain">built-in</span>`) {
		t.Error("the list does not mark the built-in profile")
	}
	body = b.do("GET", "/routing-profiles/bfd-profile?name=Palo-Alto", nil, "").Body.String()
	if !strings.Contains(body, `<fieldset class="bare" disabled>`) || !strings.Contains(body, `href="/routing-profiles/bfd-profile?new=1&amp;from=Palo-Alto">Copy to a new profile</a>`) ||
		strings.Contains(body, `value="save"`) || strings.Contains(body, `value="delete"`) || !strings.Contains(body, `value="1000"`) {
		t.Error("the page of a built-in profile can change it, or does not offer a copy")
	}
	if body = b.do("GET", "/routing-profiles/bfd-profile?new=1&from=Palo-Alto", nil, "").Body.String(); !strings.Contains(body, "<h1>Add BFD profile</h1>") ||
		!strings.Contains(body, `name="o.receive_interval" type="text" spellcheck="false" inputmode="numeric" placeholder="300" value="1000"`) || !strings.Contains(body, `value="copy of Palo-Alto"`) {
		t.Error("a copy does not start with the values of the profile copied")
	}
	if w := post("/routing-profiles/bfd-profile", url.Values{"action": {"save"}, "new": {"1"}, "name": {"SLOW"}, "comment": {"long links"}, "o.detect_multiplier": {"5"}, "o.transmit_interval": {"1000"}, "o.passive_mode": {"1"}}); w.Code != http.StatusSeeOther ||
		!strings.HasPrefix(api.gone, `PUT /api/v1/bfd-profiles/SLOW {"name":"SLOW","comment":"long links","options":{"detect_multiplier":"5","passive_mode":true,"transmit_interval":"1000"}`) {
		t.Errorf("BFD profile: %d %s", w.Code, api.gone)
	}
	if post("/routing-profiles/bfd-profile", url.Values{"action": {"delete"}, "name": {"FAST"}}); !strings.HasPrefix(api.gone, "DELETE /api/v1/bfd-profiles/FAST") {
		t.Errorf("delete: %s", api.gone)
	}
}

// The stylesheet and the script are named with a mark of their content, so
// that a browser never shows an old look after an upgrade (D220).
func TestAssetsAreNamedByContent(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	page := b.do("GET", "/status", nil, "").Body.String()
	css, js := assetMark("style.css"), assetMark("form.js")
	if len(css) != 16 || len(js) != 16 || !strings.Contains(page, `href="/static/style.css?v=`+css+`"`) || !strings.Contains(page, `src="/static/form.js?v=`+js+`"`) {
		t.Fatalf("the page does not name the files by their content: %q %q", css, js)
	}
	if w := b.do("GET", "/static/style.css?v="+css, nil, ""); w.Code != 200 || !strings.Contains(w.Header().Get("Cache-Control"), "immutable") || w.Header().Get("ETag") != `"`+css+`"` {
		t.Errorf("with its mark: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
	// Without the mark, or with an old one, it is checked every time.
	for _, path := range []string{"/static/style.css", "/static/style.css?v=0000000000000000"} {
		if w := b.do("GET", path, nil, ""); w.Code != 200 || w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d %q", path, w.Code, w.Header().Get("Cache-Control"))
		}
	}
	r := httptest.NewRequest("GET", "/static/form.js", nil)
	r.Header.Set("If-None-Match", `"`+js+`"`)
	w := httptest.NewRecorder()
	b.h.ServeHTTP(w, r)
	if w.Code != http.StatusNotModified {
		t.Errorf("a copy that is current: %d", w.Code)
	}
}

func TestOSPFOnThePages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/status?tab=ospf", nil, "").Body.String()
	for _, want := range []string{"OSPF neighbors", "OSPF neighbors up", "<code>10.203.10.1</code>", `<span class="state connecting">connecting</span> <span class="muted small">ExStart</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the overview lacks %q", want)
		}
	}
	// OSPF has a page of its own (D225); the old address of its tab leads there.
	if w := b.do("GET", "/routing/vr?name=VR-01&tab=ospf", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing/ospf?vr=VR-01" {
		t.Errorf("the old address of the OSPF tab: %d %s", w.Code, w.Header().Get("Location"))
	}
	body = b.do("GET", "/routing/ospf?vr=VR-01", nil, "").Body.String()
	for _, want := range []string{"<h1>OSPF of VR-01</h1>", `<span class="state up">enabled</span>`, "IPv4 and IPv6", `<span class="chip plain">passive</span>`, `<span class="chip plain">key</span>`, "ExStart",
		`<a href="/routing/ospf/interface?vr=VR-01&amp;index=0">`, `href="/routing/ospf/interface?vr=VR-01&amp;new=1">Add interface</a>`, `<input type="checkbox" name="enabled" value="1" checked data-submit><span><strong>Administrative State</strong></span>`, `name="action" value="switch"`,
		`tab=areas">Areas <span class="count">2</span></a>`, `tab=redistribution">Redistribution <span class="count">1</span></a>`, `tab=settings">Settings</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the OSPF page lacks %q", want)
		}
	}
	if body = b.do("GET", "/routing/ospf?vr=VR-01&tab=redistribution", nil, "").Body.String(); !strings.Contains(body, `name="redistribute_bgp" value="1" checked`) || strings.Contains(body, `name="redistribute_static" value="1" checked`) {
		t.Error("the Redistribution tab does not show what is redistributed")
	}
	body = b.do("GET", "/routing/ospf?vr=VR-01&tab=settings", nil, "").Body.String()
	for _, want := range []string{`name="enabled" value="1" checked`, `name="router_id"`, `name="o.maximum_paths"`, `name="o.spf_delay"`, `name="o.graceful_restart"`, ">Graceful Restart</button>",
		// a setting that only OSPFv2 has says so
		"Only for OSPFv2.", "Remove OSPF"} {
		if !strings.Contains(body, want) {
			t.Errorf("the settings lack %q", want)
		}
	}
	to := func(path string) func(v url.Values) string {
		return func(v url.Values) string {
			v.Set("csrf", csrf)
			v.Set("vr", "VR-01")
			return b.do("POST", path, v, own).Body.String()
		}
	}
	set, iface, area := to("/routing/ospf"), to("/routing/ospf/interface"), to("/routing/ospf/area")
	lacks := func(what string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(api.gone, want) {
				t.Errorf("%s: sent lacks %s:\n%s", what, want, api.gone)
			}
		}
	}
	// An interface has a page with tabs; a new one is added with its settings.
	body = b.do("GET", "/routing/ospf/interface?vr=VR-01&new=1", nil, "").Body.String()
	for _, want := range []string{"<h1>Add interface to OSPF</h1>", `name="interface" data-noseg`, `name="family_ipv4" value="1" checked`, `name="hello"`, `name="key"`, `name="o.priority"`, `name="o.retransmit_interval"`, `name="o.instance_id"`, "Only for OSPFv3."} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of a new interface lacks %q", want)
		}
	}
	iface(url.Values{"action": {"save"}, "new": {"1"}, "interface": {"LO-0001"}, "area": {""}, "family_ipv6": {"1"}, "key": {"k"}, "algorithm": {"md5"}, "cost": {"20"}, "bfd": {"1"}, "o.priority": {"5"}})
	lacks("add", `{"interface":"LO-0001","area":"0","address_families":["ipv6"],"cost":20,"passive":null,"network":"","hello":0,"dead":0,"bfd":true,"key":"k","key_id":0,"algorithm":"md5","options":{"priority":"5"}}`,
		// what was there is kept, the placeholder key and BGP included
		`"interface":"TUN-0001","area":"0","address_families":["ipv4","ipv6"]`, `"key":"********"`, `"asn":65001`)
	// An interface needs a name and a version, said in words, and nothing is sent.
	api.gone = ""
	if body = iface(url.Values{"action": {"save"}, "new": {"1"}, "area": {"3"}, "family_ipv4": {"1"}}); api.gone != "" || !strings.Contains(body, "Select the interface.") {
		t.Errorf("an interface without a name: sent %q", api.gone)
	}
	if body = iface(url.Values{"action": {"save"}, "new": {"1"}, "interface": {"LO-0001"}}); api.gone != "" || !strings.Contains(body, "Select OSPFv2 (IPv4), OSPFv3 (IPv6), or both.") {
		t.Errorf("an interface without a version: sent %q", api.gone)
	}
	// Without a key no algorithm is sent. The key of one that has it stays
	// when the box is left empty.
	iface(url.Values{"action": {"save"}, "new": {"1"}, "interface": {"LO-0001"}, "area": {"3"}, "family_ipv4": {"1"}, "algorithm": {"md5"}})
	lacks("add without key", `{"interface":"LO-0001","area":"3","address_families":["ipv4"],"cost":0,"passive":null,"network":"","hello":0,"dead":0,"bfd":false,"key":"","key_id":0,"algorithm":"","options":{}}`)
	iface(url.Values{"action": {"save"}, "index": {"0"}, "interface": {"TUN-0001"}, "area": {"0"}, "family_ipv4": {"1"}, "hello": {"5"}, "dead": {"20"}})
	lacks("change", `{"interface":"TUN-0001","area":"0","address_families":["ipv4"],"cost":0,"passive":null,"network":"","hello":5,"dead":20,"bfd":false,"key":"********"`)
	iface(url.Values{"action": {"delete"}, "index": {"0"}})
	if strings.Contains(api.gone, `"interface":"TUN-0001","area"`) || !strings.Contains(api.gone, `"interface":"IN-0001","area":"0.0.0.10"`) {
		t.Errorf("delete: %s", api.gone)
	}
	// The settings of the instance, with the switch; redistribution is a
	// form of its own and stays.
	set(url.Values{"form": {"settings"}, "action": {"save"}, "enabled": {"1"}, "router_id": {"10.255.0.9"}, "o.maximum_paths": {"4"}, "o.graceful_restart": {"1"}, "o.graceful_restart_grace_period": {"60"}})
	lacks("settings", `"ospf":{"enabled":true,"options":{"graceful_restart":true,"graceful_restart_grace_period":"60","maximum_paths":"4"},"router_id":"10.255.0.9","redistribute":["bgp"]`, `"interface":"TUN-0001"`)
	set(url.Values{"action": {"disable"}})
	lacks("disable", `"ospf":{"enabled":false,"options":{},"router_id":""`, `"interface":"TUN-0001"`)
	// The switch on the first tab: moved off it sends no "enabled", moved on it does (D234).
	set(url.Values{"action": {"switch"}})
	lacks("switch off", `"ospf":{"enabled":false,`, `"interface":"TUN-0001"`)
	set(url.Values{"action": {"switch"}, "enabled": {"1"}})
	lacks("switch on", `"ospf":{"enabled":true,`, `"interface":"TUN-0001"`)
	if body := b.do("GET", "/static/form.js", nil, "").Body.String(); !strings.Contains(body, `"[data-submit]"`) {
		t.Error("the script does not send a switch that is moved")
	}
	// An area has a page: its type, its ranges and its settings.
	body = b.do("GET", "/routing/ospf?vr=VR-01&tab=areas", nil, "").Body.String()
	for _, want := range []string{`<a href="/routing/ospf/area?vr=VR-01&amp;index=0"><strong>0.0.0.10</strong></a>`, "<td>Totally stubby</td>", "<td>Normal</td>", "<code>10.1.0.0/16</code>", "Add area settings"} {
		if !strings.Contains(body, want) {
			t.Errorf("the Areas tab lacks %q", want)
		}
	}
	body = b.do("GET", "/routing/ospf/area?vr=VR-01&index=0", nil, "").Body.String()
	for _, want := range []string{"<h1>Area 0.0.0.10</h1>", `<option value="stub-only" selected>`, `name="o.default_cost"`, `name="o.filter_list_in"`, `name="o.nssa_translate"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of the area lacks %q", want)
		}
	}
	area(url.Values{"action": {"save"}, "index": {"0"}, "area": {"0.0.0.10"}, "kind": {"nssa"}, "ranges": {"10.9.0.0/16\r\n10.8.0.0/16"}, "o.nssa_default_originate": {"1"}})
	lacks("area", `"areas":[{"area":"0.0.0.10","type":"nssa","no_summary":false,"ranges":["10.9.0.0/16","10.8.0.0/16"],"options":{"nssa_default_originate":true}},{"area":"0","type":"","no_summary":false,"ranges":["10.1.0.0/16"],"options":{}}]`)
	area(url.Values{"action": {"save"}, "new": {"1"}, "area": {"7"}, "kind": {"stub-only"}})
	lacks("new area", `{"area":"7","type":"stub","no_summary":true,"ranges":[],"options":{}}`)
	area(url.Values{"action": {"delete"}, "index": {"0"}})
	lacks("delete area", `"areas":[{"area":"0","type":"","no_summary":false,"ranges":["10.1.0.0/16"],"options":{}}]`)
	set(url.Values{"action": {"remove"}})
	lacks("remove", `"ospf":null`, `"asn":65001`)
}

func TestRoutingTableAndBFD(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	body := b.do("GET", "/status?tab=bfd", nil, "").Body.String()
	for _, want := range []string{"BFD sessions", "<code>169.254.1.2</code>", "BGP, OSPF", "00:13:18", `<span class="state down">down</span> <span class="muted small">init</span>`, "nothing configured"} {
		if !strings.Contains(body, want) {
			t.Errorf("the overview lacks %q", want)
		}
	}
	// The routing table is a tab of each Virtual Router and shows only
	// that Virtual Router's routes.
	body = b.do("GET", "/routing/vr?name=VR-01&tab=routes", nil, "").Body.String()
	for _, want := range []string{"<h1>VR-01</h1>", `tab=routes" aria-current="page">Routing Table</a>`, "Virtual Router · 4 routes", `on <span class="chip plain in">IN-0001</span>`, "discard",
		`<code>169.254.1.2</code> through <span class="chip plain tun">TUN-0001</span>`, "BGP", `OSPF <span class="muted small">not used: the gateway uses a better route</span>`,
		"The page does not show 7 more routes"} {
		if !strings.Contains(body, want) {
			t.Errorf("the routing table lacks %q", want)
		}
	}
	if strings.Contains(body, "taken") || strings.Contains(body, "<h2>OUT-0001</h2>") {
		t.Error("a route is marked as taken although no address was looked up, or another table is shown")
	}
	// Looking an address up: only the routes that lead to it, and the
	// longest one in use is the one taken, not the unused OSPF route.
	body = b.do("GET", "/routing/vr?name=VR-01&tab=routes&for=10.203.10.7", nil, "").Body.String()
	if strings.Contains(body, "10.201.20.0/24") || !strings.Contains(body, `<code>10.203.10.0/24</code> <span class="chip">taken</span>`) || strings.Count(body, `<span class="chip">taken</span>`) != 1 ||
		!strings.Contains(body, "3 to 10.203.10.7") || !strings.Contains(body, `value="10.203.10.7"`) {
		t.Errorf("lookup:\n%s", body)
	}
	if body := b.do("GET", "/routing/vr?name=VR-01&tab=routes&for=fd00::1", nil, "").Body.String(); !strings.Contains(body, "No route of VR-01 leads to fd00::1") {
		t.Error("an address without a route is not said to have none")
	}
	if body := b.do("GET", "/routing/vr?name=VR-01&tab=routes&for=%3Cb%3E", nil, "").Body.String(); !strings.Contains(body, "That is not an address") || strings.Contains(body, "<b>") {
		t.Error("something that is no address was looked up")
	}
}

func TestCryptoProfilePages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	// The menu has the Objects tree.
	body := b.do("GET", "/objects/ike-crypto", nil, "").Body.String()
	for _, want := range []string{`<details class="tree" data-menu="objects" open><summary class="group">Objects</summary>`, `<details class="branch" data-menu="crypto" open><summary>`, "Crypto Profiles</summary>", `<details class="branch" data-menu="certificates" open>`,
		`<a class="leaf" href="/objects/ike-crypto" aria-current="page">IKE Crypto</a>`,
		`href="/objects/ipsec-crypto"`, `href="/objects/trusted-cas"`,
		"<h1>IKE Crypto Profiles</h1>", `<a href="/objects/ike-crypto/edit?name=p1-own"><strong>p1-own</strong></a>`, "<strong>p1-builtin</strong>", "aes-256-cbc, aes-256-gcm", "group19, group14", `<span class="chip plain">site-b</span>`,
		`<span class="chip plain">built in</span>`, "IKEv2 preferred · post-quantum ml-kem-768 · a &lt;template&gt;",
		`href="/objects/ike-crypto/edit?clone=p1-builtin"`, `href="/objects/ike-crypto/edit?clone=p1-own"`,
		// What the installed strongSwan does not have is said on the profile (D278).
		`<div class="small lacks">The installed strongSwan does not support group19.</div>`,
		`<div class="small lacks">The installed strongSwan does not support group19, ml-kem-768.</div>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the IKE list lacks %q", want)
		}
	}
	// In an IPSec profile only the key exchanges for new keys (the PFS
	// group and its post-quantum method, D333) are the IKE daemon's; what
	// encrypts the traffic is the kernel's and is not marked.
	if esp := b.do("GET", "/objects/ipsec-crypto", nil, "").Body.String(); strings.Count(esp, "The installed strongSwan does not support group19, ml-kem-768.</div>") != 1 ||
		strings.Count(esp, "The installed strongSwan does not support") != 1 || !strings.Contains(esp, `<div class="muted small">post-quantum ml-kem-768 (required)</div>`) {
		t.Errorf("the IPSec list does not mark the one profile whose key exchanges are missing:\n%s", esp)
	}
	if form := b.do("GET", "/objects/ike-crypto/edit?clone=p1-builtin", nil, "").Body.String(); strings.Count(form, `<span class="lacks">The installed strongSwan does not support it.</span>`) != 2 {
		t.Error("the IKE form does not mark the two algorithms that are missing")
	}
	// The one script is loaded once, from the gateway itself; it remembers
	// which branches of the menu are folded.
	if strings.Count(body, "<script") != 1 || !strings.Contains(body, `<script src="/static/form.js?v=`+assetMark("form.js")+`"></script>`) {
		t.Error("the page does not load the one script exactly once")
	}
	if js := b.do("GET", "/static/form.js", nil, "").Body.String(); !strings.Contains(js, "details[data-menu]") || !strings.Contains(js, "[aria-current]") {
		t.Error("the script does not handle the menu")
	}
	if form := b.do("GET", "/vpn/edit", nil, "").Body.String(); strings.Count(form, "<script") != 1 {
		t.Error("the VPN Connection form loads the script twice or not at all")
	}
	// In every list the name is the way in; there is no separate Edit or Open button.
	for _, path := range []string{"/objects/ike-crypto", "/objects/ipsec-crypto", "/objects/addresses", "/objects/tags", "/routing", "/vpn"} {
		if page := b.do("GET", path, nil, "").Body.String(); strings.Contains(page, ">Edit</a>") || strings.Contains(page, ">Open</a>") {
			t.Errorf("%s still has an Edit or Open button", path)
		}
	}
	if strings.Contains(body, `edit?name=p1-builtin`) {
		t.Error("a built-in profile can be edited")
	}
	body = b.do("GET", "/objects/ipsec-crypto", nil, "").Body.String()
	for _, want := range []string{"<h1>IPSec Crypto Profiles</h1>", `<a href="/objects/ipsec-crypto/edit?name=p2-own"><strong>p2-own</strong></a>`, `<span class="muted">in the cipher</span>`, "group19", `<span class="muted">none</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the IPSec list lacks %q", want)
		}
	}
	// Editing: the chosen algorithms come first, in their order.
	body = b.do("GET", "/objects/ike-crypto/edit?name=p1-own", nil, "").Body.String()
	if !strings.Contains(body, `value="p1-own" spellcheck="false" autocapitalize="none" required readonly`) ||
		strings.Index(body, `name="dh" value="ecp256" checked`) > strings.Index(body, `name="dh" value="modp2048" checked`) ||
		strings.Index(body, `name="dh" value="modp2048" checked`) > strings.Index(body, `name="dh" value="ecp384">`) ||
		!strings.Contains(body, `name="encryption" value="aes128">`) || !strings.Contains(body, "note &lt;aes128&gt;") || !strings.Contains(body, `value="delete"`) {
		t.Errorf("edit form:\n%s", body)
	}
	// IKEv1's DPD timeout is never shown (D333), not even for a profile
	// that still has one.
	for _, path := range []string{"/objects/ike-crypto/edit?name=p1-own", "/objects/ike-crypto/edit?clone=p1-builtin", "/objects/ike-crypto/edit"} {
		if form := b.do("GET", path, nil, "").Body.String(); strings.Contains(form, "dpd_timeout") || strings.Contains(form, "Give up after") || strings.Contains(form, "IKEv1 only") {
			t.Errorf("%s shows IKEv1's DPD timeout", path)
		}
	}
	// An IPSec profile's post-quantum key exchange (D333), as the IKE
	// profile's: the same fieldset, on its tab, which is marked when one
	// is chosen (D381).
	body = b.do("GET", "/objects/ipsec-crypto/edit?name=p2-own", nil, "").Body.String()
	if pq := partOf(body, "data-panel", "pq"); !strings.HasPrefix(pq, `<div class="panel" data-panel="pq" hidden>`) || !strings.Contains(pq, "Post-quantum key exchange</legend>") ||
		!strings.Contains(body, `data-tab="pq" formnovalidate>Post-Quantum <span class="count">on</span></button>`) ||
		!strings.Contains(body, `name="additional_ke" value="mlkem768" checked`) || !strings.Contains(body, `name="pq_required" value="1" checked> Refuse a peer that does not offer it`) ||
		!strings.Contains(body, `<span class="lacks">The installed strongSwan does not support it.</span>`) {
		t.Errorf("IPSec edit form:\n%s", body)
	}
	// A copy of a built-in profile is a new one without a name; a built-in
	// one cannot be opened for editing.
	body = b.do("GET", "/objects/ike-crypto/edit?clone=p1-builtin", nil, "").Body.String()
	if !strings.Contains(body, "This is a copy of p1-builtin") || !strings.Contains(body, `name="name" type="text" value=""`) || !strings.Contains(body, `name="additional_ke" value="mlkem768" checked`) ||
		strings.Contains(body, `value="delete"`) || !strings.Contains(body, `<option value="0" selected>`) {
		t.Errorf("copy form:\n%s", body)
	}
	if w := b.do("GET", "/objects/ike-crypto/edit?name=p1-builtin", nil, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a built-in profile opened for editing: %d", w.Code)
	}
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", path, v, own)
	}
	// Saving sends the ticked algorithms in the order of the form.
	w := post("/objects/ike-crypto/edit", url.Values{"new": {"1"}, "action": {"save"}, "name": {"p1-new"}, "version": {"2"}, "lifetime": {"4h"},
		"encryption": {"aes256", "aes128"}, "integrity": {"sha256"}, "dh": {"ecp384", "ecp256"}, "dpd": {"1"}, "dpd_interval": {"10s"}, "dpd_action": {"restart"}, "fragmentation": {"1"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/objects/ike-crypto?done=saved" || !strings.HasPrefix(api.gone, "PUT /api/v1/ike-profiles/p1-new ") ||
		!strings.Contains(api.gone, `"encryption":["aes256","aes128"],"integrity":["sha256"],"dh":["ecp384","ecp256"],"additional_ke":[],"pq_required":false,"lifetime":"4h"`) ||
		!strings.Contains(api.gone, `"dpd":true,"dpd_interval":"10s"`) {
		t.Errorf("save: %d %s", w.Code, api.gone)
	}
	// A name that is taken, also by a built-in profile, is refused before anything is sent.
	api.gone = ""
	if body := post("/objects/ike-crypto/edit", url.Values{"new": {"1"}, "action": {"save"}, "name": {"p1-builtin"}}).Body.String(); !strings.Contains(body, "A profile with the name p1-builtin exists already") || api.gone != "" {
		t.Errorf("a taken name: %s", api.gone)
	}
	w = post("/objects/ipsec-crypto/edit", url.Values{"action": {"save"}, "name": {"p2-own"}, "encryption": {"aes256gcm16"}, "pfs_dh": {"ecp384"}, "lifetime": {"30m"}, "anti_replay": {"1"}, "replay_window": {"256"}, "copy_tos": {"1"}})
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(api.gone, "PUT /api/v1/ipsec-profiles/p2-own ") ||
		!strings.Contains(api.gone, `"encryption":["aes256gcm16"],"integrity":[],"pfs_dh":"ecp384","additional_ke":[],"pq_required":false,"lifetime":"30m","anti_replay":true,"replay_window":256,"copy_df":false,"copy_tos":true`) {
		t.Errorf("save IPSec: %d %s", w.Code, api.gone)
	}
	w = post("/objects/ipsec-crypto/edit", url.Values{"action": {"save"}, "name": {"p2-own"}, "encryption": {"aes256gcm16"}, "pfs_dh": {"ecp384"}, "additional_ke": {"mlkem1024"}, "pq_required": {"1"},
		"lifetime": {"30m"}, "anti_replay": {"1"}, "replay_window": {"256"}})
	if w.Code != http.StatusSeeOther || !strings.Contains(api.gone, `"pfs_dh":"ecp384","additional_ke":["mlkem1024"],"pq_required":true,"lifetime":"30m"`) {
		t.Errorf("save IPSec with ML-KEM: %d %s", w.Code, api.gone)
	}
	w = post("/objects/ipsec-crypto/edit", url.Values{"action": {"delete"}, "name": {"p2-own"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/objects/ipsec-crypto?done=deleted" || !strings.HasPrefix(api.gone, "DELETE /api/v1/ipsec-profiles/p2-own") {
		t.Errorf("delete: %d %s", w.Code, api.gone)
	}
}

func TestAddressAndTagPages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/objects/addresses", nil, "").Body.String()
	for _, want := range []string{"<h1>Addresses</h1>", `<a href="/objects/addresses" aria-current="page">`, `href="/objects/tags"`, "<strong>site-b-gw</strong>", "their &lt;gateway&gt;",
		"<td>host</td>", "<td>network</td>", "<td>host name</td>", `<a class="tag tag-red" href="/objects/addresses?tag=prod">prod</a>`, `<span class="chip plain">site-b</span>`,
		`<a href="/objects/addresses?edit=site-b-gw#form"><strong>site-b-gw</strong></a>`, "Add Address", `<span class="tag tag-green">lab</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the Addresses page lacks %q", want)
		}
	}
	// In the menu, Tags is the last entry of the Objects tree.
	if a, c, tg, sys := strings.Index(body, `href="/objects/addresses"`), strings.Index(body, `href="/objects/trusted-cas"`), strings.Index(body, `href="/objects/tags"`), strings.Index(body, `<div class="group">System</div>`); !(a < c && c < tg && tg < sys) {
		t.Error("Tags is not at the bottom of the Objects tree")
	}
	// Narrowed to a tag.
	body = b.do("GET", "/objects/addresses?tag=prod", nil, "").Body.String()
	if !strings.Contains(body, "<strong>site-b-gw</strong>") || strings.Contains(body, "<strong>branch-lan</strong>") || !strings.Contains(body, "The list shows only the addresses with the tag") {
		t.Error("the list is not narrowed to the tag")
	}
	// Editing: the form is open with the object in it, its name fixed.
	body = b.do("GET", "/objects/addresses?edit=site-b-gw", nil, "").Body.String()
	if !strings.Contains(body, `<details id="form" open><summary class="addbutton">Change site-b-gw</summary>`) || !strings.Contains(body, `value="site-b-gw" spellcheck="false" autocapitalize="none" required readonly`) ||
		!strings.Contains(body, `name="tags" value="prod" checked`) || strings.Contains(body, `name="tags" value="lab" checked`) || !strings.Contains(body, `value="delete"`) {
		t.Errorf("edit form:\n%s", body)
	}
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", path, v, own)
	}
	w := post("/objects/addresses", url.Values{"new": {"1"}, "action": {"save"}, "name": {"new-net"}, "value": {" 10.7.0.0/16 "}, "comment": {"c"}, "tags": {"prod", "lab"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/objects/addresses?done=saved" ||
		api.gone != `PUT /api/v1/addresses/new-net {"name":"new-net","value":"10.7.0.0/16","comment":"c","tags":["prod","lab"],"kind":"","used_by":null}` {
		t.Errorf("save: %d %s", w.Code, api.gone)
	}
	api.gone = ""
	if body := post("/objects/addresses", url.Values{"new": {"1"}, "action": {"save"}, "name": {"branch-lan"}, "value": {"10.0.0.0/8"}}).Body.String(); !strings.Contains(body, "The name branch-lan is in use already") || api.gone != "" {
		t.Errorf("a taken name: %s", api.gone)
	}
	if w := post("/objects/addresses", url.Values{"action": {"delete"}, "name": {"branch-lan"}}); w.Code != http.StatusSeeOther || !strings.HasPrefix(api.gone, "DELETE /api/v1/addresses/branch-lan") {
		t.Errorf("delete: %d %s", w.Code, api.gone)
	}

	// What went with it, such as a pre-shared key, is said on the page that
	// follows, whose form is for a new one (D365).
	api.problems = []string{"VPN Connection site-b: the peer has a different address now, thus the gateway removed its pre-shared key"}
	if w := post("/objects/addresses", url.Values{"action": {"delete"}, "name": {"site-b-gw"}, "value": {"192.0.2.3"}}); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "the gateway removed its pre-shared key") ||
		!strings.Contains(w.Body.String(), "The object is removed from the candidate configuration.") || !strings.Contains(w.Body.String(), `<summary class="addbutton">Add Address</summary>`) || strings.Contains(w.Body.String(), `name="value" type="text" value="192.0.2.3"`) {
		t.Errorf("delete, with a key taken out: %d %s", w.Code, w.Header().Get("Location"))
	}
	api.problems = nil

	body = b.do("GET", "/objects/tags", nil, "").Body.String()
	for _, want := range []string{"<h1>Tags</h1>", `<a class="tag tag-red" href="/objects/tags?edit=prod#form">prod</a>`, "production", `<span class="chip plain">VPN Connection site-b</span>`, "nothing yet",
		`<input type="radio" name="color" value="blue" checked>`, `<span class="tag tag-purple">purple</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the Tags page lacks %q", want)
		}
	}
	if body := b.do("GET", "/objects/tags?edit=prod", nil, "").Body.String(); !strings.Contains(body, `name="color" value="red" checked`) || !strings.Contains(body, "When you delete a tag, the gateway removes it from all items that have it") {
		t.Error("the tag form does not hold the tag")
	}
	w = post("/objects/tags", url.Values{"new": {"1"}, "action": {"save"}, "name": {"dmz"}, "color": {"cyan"}})
	if w.Code != http.StatusSeeOther || api.gone != `PUT /api/v1/tags/dmz {"name":"dmz","color":"cyan","comment":"","used_by":null}` {
		t.Errorf("save tag: %d %s", w.Code, api.gone)
	}

	// The VPN Connection form offers the objects and the tags, and the
	// list shows them.
	api.conns = []map[string]any{{"name": "site-b", "enabled": true, "peer_address": "site-b-gw", "outside_interface": "OUT-0001", "local_address": "192.0.2.1",
		"local_auth": "psk", "peer_auth": "psk", "tunnel_interface": "TUN-0001", "tags": []string{"prod"}, "proxy_id_local": []string{}, "proxy_id_remote": []string{}},
		{"name": "site-c", "enabled": true, "peer_address": "198.51.100.9", "outside_interface": "OUT-0001", "local_address": "192.0.2.1", "local_auth": "psk", "peer_auth": "psk", "tunnel_interface": "TUN-0002"}}
	body = b.do("GET", "/vpn", nil, "").Body.String()
	for _, want := range []string{`<a class="tag tag-red" href="/vpn?tag=prod">prod</a>`, `<span class="chip plain">site-b-gw</span><div class="muted small"><code>192.0.2.3</code></div>`, "<code>198.51.100.9</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the VPN list lacks %q", want)
		}
	}
	// The name is the way into a VPN Connection; there is no separate Edit link.
	if !strings.Contains(body, `<a href="/vpn/edit?name=site-b"><strong>site-b</strong></a>`) || strings.Contains(body, ">Edit</a>") {
		t.Error("the VPN Connection's name is not the link to it")
	}
	if body := b.do("GET", "/vpn?tag=prod", nil, "").Body.String(); strings.Contains(body, "<strong>site-c</strong>") || !strings.Contains(body, "<strong>site-b</strong>") {
		t.Error("the VPN list is not narrowed to the tag")
	}
	form := b.do("GET", "/vpn/edit?name=site-b", nil, "").Body.String()
	for _, want := range []string{`list="peerobjects"`, `<option value="site-b-gw">192.0.2.3</option>`, `<option value="partner">vpn.example.net</option>`,
		`name="tags" value="prod" checked`, `name="tags" value="lab">`, "<code>branch-lan</code> (10.2.0.0/16)"} {
		if !strings.Contains(form, want) {
			t.Errorf("the VPN form lacks %q", want)
		}
	}
	// A network is no peer, a host name no Proxy ID: neither is offered there.
	if strings.Contains(form, `<option value="branch-lan">`) || strings.Contains(form, "<code>partner</code>") {
		t.Error("the form offers an object where it cannot be used")
	}
}

func TestVPNConnectionTabs(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	api.conns = []map[string]any{{"name": "site-b", "enabled": true, "peer_address": "192.0.2.3", "outside_interface": "OUT-0001", "local_address": "192.0.2.1",
		"local_auth": "psk", "peer_auth": "psk", "psk": "********", "tunnel_interface": "TUN-0001", "ike_profile": "p1-default", "ipsec_profile": "p2-default",
		"proxy_id_family": "ipv4", "proxy_id_local": []string{"10.1.0.0/16"}, "proxy_id_remote": []string{}, "negotiation": "initiate"}}
	// Every part of the form is in the page; only the open tab is shown.
	// The name in the list leads to the Status tab, the first one (D272).
	first := b.do("GET", "/vpn/edit?name=site-b", nil, "").Body.String()
	for _, want := range []string{`data-tab="status" formnovalidate aria-current="page">Status</button>`, `<div class="panel" data-panel="status">`,
		`data-tab="general" formnovalidate>General</button>`, `<div class="panel" data-panel="general" hidden>`, `<th scope="row">State</th>`} {
		if !strings.Contains(first, want) {
			t.Errorf("the status tab lacks %q", want)
		}
	}
	body := b.do("GET", "/vpn/edit?name=site-b&tab=general", nil, "").Body.String()
	for _, want := range []string{`<a href="/vpn">VPN Connections</a>`, "<h1>site-b</h1>", `data-tab="general" formnovalidate aria-current="page">General</button>`,
		`data-tab="auth" formnovalidate>Authentication</button>`, `data-tab="crypto" formnovalidate>Crypto</button>`,
		`Proxy IDs <span class="count">set</span></button>`, `<div class="panel" data-panel="general">`, `<div class="panel" data-panel="auth" hidden>`,
		`<div class="panel" data-panel="proxy" hidden>`, `name="tab" value="general"`, `name="psk"`, `name="ike_profile"`, `name="proxy_id_local"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the form lacks %q", want)
		}
	}
	// The address family is on the Proxy IDs tab, above the networks it applies to.
	if crypto, proxy := strings.Index(body, `data-panel="crypto"`), strings.Index(body, `data-panel="proxy"`); strings.Contains(body[crypto:proxy], "proxy_id_family") ||
		!strings.Contains(body[crypto:proxy], `name="ike_profile"`) || !strings.Contains(body[crypto:proxy], `name="ipsec_profile"`) || !strings.Contains(body[crypto:proxy], `name="negotiation"`) ||
		!strings.Contains(body[proxy:], `name="proxy_id_family" value="both"`) || strings.Index(body, `name="proxy_id_family"`) > strings.Index(body, `name="proxy_id_local"`) {
		t.Error("the address family is not at the top of the Proxy IDs tab")
	}
	// Enter in a field saves: the first submit button is Save, not a tab.
	inForm := body[strings.Index(body, `<form method="post" action="/vpn/edit"`):]
	if first := strings.Index(inForm, `type="submit"`); first < 0 || !strings.Contains(inForm[first:first+60], `name="action" value="save"`) {
		t.Error("the first submit button of the form is not Save")
	}
	// A tab can be opened by its address.
	if body := b.do("GET", "/vpn/edit?name=site-b&tab=proxy", nil, "").Body.String(); !strings.Contains(body, `<div class="panel" data-panel="proxy">`) || !strings.Contains(body, `<div class="panel" data-panel="general" hidden>`) {
		t.Error("?tab=proxy does not open the Proxy IDs tab")
	}
	// Without the script a tab is a button: the form comes back with that
	// tab open and with what was typed, and nothing is saved.
	api.gone = ""
	form := url.Values{"csrf": {csrf}, "name": {"site-b"}, "tab": {"general"}, "peer_addresses": {"198.51.100.77"}, "enabled": {"1"}, "outside_interface": {"OUT-0001"},
		"local_address": {"192.0.2.1"}, "tunnel_interface": {"TUN-0001"}, "local_auth": {"psk"}, "peer_auth": {"psk"}, "ike_profile": {"p1-default"}, "ipsec_profile": {"p2-default"},
		"proxy_id_family": {"ipv4"}, "proxy_id_local": {"10.1.0.0/16"}, "negotiation": {"initiate"}, "action": {"tab-crypto"}}
	body = b.do("POST", "/vpn/edit", form, own).Body.String()
	if api.gone != "" || !strings.Contains(body, `<div class="panel" data-panel="crypto">`) || !strings.Contains(body, `value="198.51.100.77"`) || !strings.Contains(body, `name="tab" value="crypto"`) ||
		!strings.Contains(body, `data-tab="crypto" formnovalidate aria-current="page"`) {
		t.Errorf("switching tabs without the script: sent %q", api.gone)
	}
	// Save from any tab stores all of them.
	form.Set("action", "save")
	form.Set("tab", "crypto")
	form.Set("negotiation", "wait")
	if w := b.do("POST", "/vpn/edit", form, own); w.Code != http.StatusSeeOther || api.put["peer_address"] != "198.51.100.77" || api.put["negotiation"] != "wait" ||
		fmt.Sprint(api.put["proxy_id_local"]) != "[10.1.0.0/16]" || api.put["psk"] != "********" {
		t.Errorf("save: %d %v", w.Code, api.put)
	}
	// A missing name is asked for on the General tab, wherever Save was pressed.
	form.Set("name", "")
	form.Set("new", "1")
	if body := b.do("POST", "/vpn/edit", form, own).Body.String(); !strings.Contains(body, "Give the VPN Connection a name.") || !strings.Contains(body, `<div class="panel" data-panel="general">`) {
		t.Error("a missing name does not bring the General tab")
	}
	if js := b.do("GET", "/static/form.js", nil, "").Body.String(); !strings.Contains(js, "button[data-tab]") || !strings.Contains(js, "[data-panel]") {
		t.Error("the script does not handle the tabs")
	}
}

func TestBGPStatusPages(t *testing.T) {
	b, fake, _ := newBrowser(t, true)
	csrf := b.in()
	has := func(what, body string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", what, want)
			}
		}
	}
	// The BGP page leads to the status: a tab, and a link on each neighbor.
	has("the BGP page", b.do("GET", "/routing/bgp?vr=VR-01", nil, "").Body.String(),
		`<a href="/routing/bgp/status?vr=VR-01">Status</a>`, `<a href="/routing/bgp/status?vr=VR-01&amp;neighbor=169.254.1.2">Status</a>`)
	// The old address of a neighbor's routes leads to the new page.
	if w := b.do("GET", "/routing/bgp?vr=VR-01&neighbor=169.254.1.2", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing/bgp/status?vr=VR-01&neighbor=169.254.1.2&tab=routes" {
		t.Errorf("the old address: %d %s", w.Code, w.Header().Get("Location"))
	}
	// BGP of the Virtual Router: its peers, and the table per address family.
	has("the peers", b.do("GET", "/routing/bgp/status?vr=VR-01", nil, "").Body.String(),
		"<h1>BGP status of VR-01</h1>", `<span class="state up">running</span>`, "AS 65001 · router ID 10.201.20.1 · 1 of 2 peers established",
		`<a href="/routing/bgp/status?vr=VR-01&amp;neighbor=169.254.1.2"><strong><code>169.254.1.2</code></strong></a> <span class="chip plain">BFD</span> <span class="chip plain">SITE-B</span>`,
		`<span class="state connecting">connecting</span> <span class="muted small">Active</span>`, `<td class="num">40</td><td class="num">41</td>`,
		`IPv4 Routes <span class="count">2</span>`, `IPv6 Routes <span class="count">1</span>`, ">Refresh</a>")
	body := b.do("GET", "/routing/bgp/status?vr=VR-01&tab=ipv4", nil, "").Body.String()
	has("the IPv4 table", body, `<span class="state up">best</span> <span class="muted small">Local Pref</span>`, `<span class="state disabled">alternate</span>`,
		`<a href="/routing/bgp/status?vr=VR-01&amp;neighbor=169.254.2.2"><code>169.254.2.2</code></a>`, `<span class="muted">this gateway</span>`, `<td class="num">32768</td>`,
		// the network is written once, on its first path
		`<tr class="off" data-find="10.203.10.0/24 169.254.2.2 169.254.2.2 64512 igp"><td></td>`)
	if strings.Contains(body, ">-1<") || strings.Contains(body, "fd00:203:10::/64") {
		t.Error("the IPv4 table shows a number that is not set, or an IPv6 route")
	}
	has("the IPv6 table", b.do("GET", "/routing/bgp/status?vr=VR-01&tab=ipv6", nil, "").Body.String(), "<code>fd00:203:10::/64</code>")
	// One peer: its session, and the routes received, advertised and filtered.
	at := "/routing/bgp/status?vr=VR-01&neighbor=169.254.1.2"
	has("the summary", b.do("GET", at, nil, "").Body.String(), "<h1>BGP peer 169.254.1.2</h1>", "for 00:13:18 · AS 64512, external",
		`<th scope="row">Remote router ID</th><td><code>10.203.10.1</code> <span class="muted small">site-b</span>`, "<code>169.254.1.2:32938</code>", "30 s", "keepalive every 10 s",
		"up, 3 × 300 ms", "established 4 times, dropped 3 times", "Peer closed the session", "<td>IPv4 Unicast</td>", `<td>Update</td><td class="num">6</td><td class="num">7</td>`,
		"route refresh: advertised and received", `Routes <span class="count">2</span>`, `Advertised <span class="count">2</span>`, `Received <span class="count">2</span>`, `Filtered <span class="count">1</span>`,
		// the session's counters and the routing daemon's prefix counts are on the summary
		`<th scope="row">Dropped: AS path loop</th><td>1</td>`, "<h2>Prefix Counts</h2>", `<td>IPv4 Unicast</td><td>Adj-in</td><td class="num">4</td>`)
	body = b.do("GET", at+"&tab=routes", nil, "").Body.String()
	has("the routes received", body, "<h2>Routes</h2>", `after route map <span class="chip plain">FROM-PEER</span>`, `<span class="state up">best</span>`, `<span class="state disabled">alternate</span>`, "64512 65009", `<td class="num">250</td><td class="num">0</td>`)
	if strings.Contains(body, "10.203.99.0/24") || strings.Contains(body, ">-1<") {
		t.Error("the routes received show a filtered route, or a number that is not set")
	}
	has("the routes advertised", b.do("GET", at+"&tab=advertised", nil, "").Body.String(), "no outbound route map", `<span class="muted">local</span></td><td class="num">77</td>`, "64999")
	body = b.do("GET", at+"&tab=received", nil, "").Body.String()
	has("the routes received", body, "<h2>Received</h2>", "<code>10.203.99.0/24</code>")
	// Filtered is the routing daemon's own list, not what is left of Received.
	filtered := b.do("GET", at+"&tab=filtered", nil, "").Body.String()
	has("the routes filtered", filtered, "<h2>Filtered</h2>", "<code>10.203.77.0/24</code>")
	if strings.Contains(filtered, "10.203.99.0/24") {
		t.Error("the filtered routes were worked out from the received ones")
	}
	if strings.Contains(body, "by the inbound policy") || strings.Contains(body, "the local AS is in the path") {
		t.Error("the filtered routes carry a reason the gateway worked out")
	}
	if strings.Contains(body, "10.203.20.0/24") {
		t.Error("the routes filtered show an accepted route")
	}
	// The tables can be narrowed as one types; a peer has its actions, and
	// a reset is asked about first (D228).
	has("the filter", b.do("GET", "/routing/bgp/status?vr=VR-01&tab=ipv4", nil, "").Body.String(), `type="search" data-filter`, `data-find="10.203.10.0/24 169.254.1.2 169.254.1.2 64512 igp"`)
	body = b.do("GET", at, nil, "").Body.String()
	has("the actions", body, `value="in">Refresh Routes In</button>`, `value="out">Resend Routes Out</button>`, `href="/routing/bgp/status?vr=VR-01&amp;neighbor=169.254.1.2&amp;ask=reset">Reset Session</a>`)
	if strings.Contains(body, `value="session"`) {
		t.Error("the reset is offered without being asked about")
	}
	has("the question", b.do("GET", at+"&ask=reset", nil, "").Body.String(), "<strong>Reset the session with 169.254.1.2?</strong>", `<button class="danger" type="submit" name="action" value="session">Reset Session</button>`)
	for what, note := range map[string]string{"in": "The gateway asked 169.254.1.2 to send its routes again.", "out": "The gateway sent its routes to 169.254.1.2 again.", "session": "The session with 169.254.1.2 was reset."} {
		w := b.do("POST", "/routing/bgp/status", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "neighbor": {"169.254.1.2"}, "action": {what}}, own)
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != at+"&done="+what || fake.gone != `POST /api/v1/bgp-clear {"neighbor":"169.254.1.2","vr":"VR-01","what":"`+what+`"}` {
			t.Errorf("%s: %d %s, sent %s", what, w.Code, w.Header().Get("Location"), fake.gone)
		}
		has("the note", b.do("GET", at+"&done="+what, nil, "").Body.String(), note)
	}
	if w := b.do("POST", "/routing/bgp/status", url.Values{"csrf": {csrf}, "vr": {"VR-01"}, "neighbor": {"169.254.1.2"}, "action": {"drop"}}, own); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown action: %d", w.Code)
	}
	// A neighbor that is only in the candidate has nothing to show yet.
	has("a neighbor not active", b.do("GET", "/routing/bgp/status?vr=VR-01&neighbor=169.254.1.6", nil, "").Body.String(), "169.254.1.6 is not an active neighbor yet. Commit first.")
}

func TestRouteMapPages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	has := func(what, body string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", what, want)
			}
		}
	}
	// The list, with no button in a row; a name leads to the route map.
	body := b.do("GET", "/routing-profiles/route-maps", nil, "").Body.String()
	has("the list", body, `<a href="/routing-profiles/route-map?name=BY-MARK"><strong>BY-MARK</strong></a>`, `<td class="num">3</td>`, "VR-01: routes received from 169.254.1.2",
		`href="/routing-profiles/route-map?new=1">Add Route Map</a>`, `<a class="leaf" href="/routing-profiles/as-path-lists"`, `<a class="leaf" href="/routing-profiles/community-lists"`)
	if strings.Contains(body, "<button") && strings.Contains(body, `value="rule-delete"`) {
		t.Error("the list has buttons in its rows")
	}
	// A route map: its rules in words, each a link to its page.
	has("the route map", b.do("GET", "/routing-profiles/route-map?name=BY-MARK", nil, "").Body.String(), "<h1>Route map BY-MARK</h1>",
		`<a href="/routing-profiles/route-map/rule?name=BY-MARK&amp;index=0"><strong>1</strong></a>`, "<div>Community: 65001:100</div><div>Origin AS: 64512</div>", "<div>Communities added: 65001:200 no-export</div>",
		`<span class="state down">deny</span>`, "<div>Prefix List: BRANCH</div><div>Transit AS: 65009</div>", "<div>Communities replaced by: 65001:1</div>", "<div>AS Path List: FROM-64512</div>",
		"<div>Community List: GOLD, exact match</div>", "<div>Weight: 200</div>", `<div class="muted small">Continue: Next Rule</div>`, "every other route", ">Add rule</a>")
	// A rule: four tabs, what it has filled in, and every further setting.
	body = b.do("GET", "/routing-profiles/route-map/rule?name=BY-MARK&index=2", nil, "").Body.String()
	has("the rule", body, "<h1>Rule 3 of BY-MARK</h1>", ">General</button>", ">Match</button>", ">Set</button>", ">Flow</button>", `name="place" type="text" inputmode="numeric" value="3"`,
		`name="set_communities" type="text" spellcheck="false" placeholder="none" value="65001:1"`, `<option value="replace" selected>Replace them</option>`,
		`<option value="FROM-64512" selected>FROM-64512</option>`, `<option value="GOLD" selected>GOLD</option>`, `name="o.community_exact" value="1" checked`, `name="o.set_weight"`, `value="200"`,
		`name="o.large_community_list"`, `name="o.match_source_protocol"`, `name="o.set_next_hop_ipv4"`, `name="o.set_large_communities"`, `name="o.call"`, `name="o.description"`)
	// Only the lists of the right kind are offered.
	if i := strings.Index(body, `name="o.large_community_list"`); i < 0 || !strings.Contains(body[i:i+300], `<option value="BIG">BIG</option>`) || strings.Contains(body[i:i+300], "GOLD") {
		t.Error("the large community lists offered are not the large ones")
	}
	rule := func(v url.Values) string {
		v.Set("csrf", csrf)
		return b.do("POST", "/routing-profiles/route-map/rule", v, own).Body.String()
	}
	// A new route map goes on to its first rule, and exists once that is saved.
	v := url.Values{"csrf": {csrf}, "action": {"save"}, "new": {"1"}, "name": {"NEW"}, "comment": {"for a test"}}
	if w := b.do("POST", "/routing-profiles/route-map", v, own); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing-profiles/route-map/rule?name=NEW&new=1&comment=for+a+test" {
		t.Errorf("a new route map: %d %s", w.Code, w.Header().Get("Location"))
	}
	has("the first rule", b.do("GET", "/routing-profiles/route-map/rule?name=NEW&new=1&comment=for+a+test", nil, "").Body.String(), "<h1>First rule of route map NEW</h1>", `name="comment" value="for a test"`)
	rule(url.Values{"action": {"save"}, "new": {"1"}, "name": {"NEW"}, "comment": {"for a test"}, "rule_action": {"permit"}, "community": {"65001:100"}, "origin_as": {"64512"}, "through_as": {"65009"},
		"set_communities": {"65001:200, no-export"}, "replace_communities": {"1"}, "o.as_path_list": {"FROM-64512"}, "o.set_weight": {"50"}, "o.on_match": {"goto"}, "o.on_match_rule": {"2"}, "o.description": {"first rule"}})
	for _, want := range []string{`PUT /api/v1/route-maps/NEW {"name":"NEW","comment":"for a test","rules":[{"action":"permit"`,
		`"match_community":"65001:100","match_origin_as":64512,"match_through_as":65009,"set_communities":["65001:200","no-export"],"replace_communities":true,`,
		`"options":{"as_path_list":"FROM-64512","description":"first rule","on_match":"goto","on_match_rule":"2","set_weight":"50"}`} {
		if !strings.Contains(api.gone, want) {
			t.Errorf("a new route map: sent lacks %s:\n%s", want, api.gone)
		}
	}
	// "Replace" without a community to put there means nothing.
	rule(url.Values{"action": {"save"}, "new": {"1"}, "name": {"NEW"}, "replace_communities": {"1"}})
	if !strings.Contains(api.gone, `"set_communities":[],"replace_communities":false`) {
		t.Errorf("sent %s", api.gone)
	}
	api.gone = ""
	if body := rule(url.Values{"action": {"save"}, "new": {"1"}, "name": {"NEW"}, "origin_as": {"sixty"}}); !strings.Contains(body, "An AS number must be a number") || api.gone != "" {
		t.Error("an AS number that is no number passed")
	}
	// A rule is moved by its position, and the others keep their order.
	rule(url.Values{"action": {"save"}, "name": {"BY-MARK"}, "index": {"2"}, "place": {"1"}, "rule_action": {"deny"}})
	if !strings.Contains(api.gone, `"rules":[{"action":"deny","match_prefix_list":""`) || strings.Index(api.gone, `"match_community":"65001:100"`) > strings.Index(api.gone, `"match_through_as":65009`) ||
		strings.Count(api.gone, `"action":`) != 3 {
		t.Errorf("a moved rule: %s", api.gone)
	}
	api.gone = ""
	if body := rule(url.Values{"action": {"save"}, "name": {"BY-MARK"}, "index": {"2"}, "place": {"9"}}); !strings.Contains(body, "The position must be a number from 1 to 3.") || api.gone != "" {
		t.Error("a position beyond the rules passed")
	}
	rule(url.Values{"action": {"delete"}, "name": {"BY-MARK"}, "index": {"0"}})
	if strings.Contains(api.gone, `"match_origin_as":64512`) || strings.Count(api.gone, `"action":`) != 2 {
		t.Errorf("a deleted rule: %s", api.gone)
	}
	// The last rule is not deleted: the route map is.
	api.gone = ""
	if body := rule(url.Values{"action": {"delete"}, "name": {"TO-PEER"}, "index": {"0"}}); !strings.Contains(body, "A route map must have at least one rule. To remove the last rule, delete the route map.") || api.gone != "" {
		t.Error("the last rule of a route map was deleted")
	}
	// The comment is saved with the rules kept; the route map is deleted whole.
	b.do("POST", "/routing-profiles/route-map", url.Values{"csrf": {csrf}, "action": {"save"}, "name": {"TO-PEER"}, "comment": {"outbound"}}, own)
	if !strings.Contains(api.gone, `PUT /api/v1/route-maps/TO-PEER {"name":"TO-PEER","comment":"outbound","rules":[{"action":"permit"`) || !strings.Contains(api.gone, `"set_as_path_prepend":[65001,65001]`) {
		t.Errorf("the comment: %s", api.gone)
	}
	b.do("POST", "/routing-profiles/route-map", url.Values{"csrf": {csrf}, "action": {"delete"}, "name": {"TO-PEER"}}, own)
	if !strings.HasPrefix(api.gone, "DELETE /api/v1/route-maps/TO-PEER") {
		t.Errorf("delete: %s", api.gone)
	}
}

func TestPrefixListPages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/routing-profiles/prefix-lists", nil, "").Body.String()
	for _, want := range []string{`<a href="/routing-profiles/prefix-list?name=BRANCH"><strong>BRANCH</strong></a>`, `<span class="state up">permit</span> <code>10.2.0.0/16</code> le 24`,
		`<span class="state down">deny</span> <code>10.3.3.0/24</code>`, "FROM-PEER", ">Add Prefix List</a>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the list lacks %q", want)
		}
	}
	if strings.Contains(body, "<button") && strings.Contains(body, "entry-delete") {
		t.Error("the list has buttons in its rows")
	}
	// A list is a page; its entries are lines in the usual notation.
	body = b.do("GET", "/routing-profiles/prefix-list?name=BRANCH", nil, "").Body.String()
	for _, want := range []string{"<h1>Prefix list BRANCH</h1>", `name="entries" value="10.2.0.0/16 le 24"`, `name="entries" value="deny 10.3.3.0/24"`, "Used by: FROM-PEER."} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	post := func(v url.Values) string {
		v.Set("csrf", csrf)
		return b.do("POST", "/routing-profiles/prefix-list", v, own).Body.String()
	}
	post(url.Values{"action": {"save"}, "new": {"1"}, "name": {"SITES"}, "comment": {"all sites"}, "entries": {"10.0.0.0/8  ge 16 le /24", "deny 2001:db8::/32 le 48", "permit 192.168.1.0/24", " "}})
	if want := `PUT /api/v1/prefix-lists/SITES {"name":"SITES","comment":"all sites","entries":[{"action":"permit","prefix":"10.0.0.0/8","ge":16,"le":24},{"action":"deny","prefix":"2001:db8::/32","ge":0,"le":48},{"action":"permit","prefix":"192.168.1.0/24","ge":0,"le":0}],"used_by":null}`; api.gone != want {
		t.Errorf("sent %s", api.gone)
	}
	// A line that cannot be read is said in words, and what was typed stays.
	api.gone = ""
	for line, want := range map[string]string{"10.0.0.0/8 upto 24": "after the network, type ge or le, not upto.", "10.0.0.0/8 le": "type a network, then ge or le and a length", "10.0.0.0/8 le many": "many is not a prefix length."} {
		body = post(url.Values{"action": {"save"}, "new": {"1"}, "name": {"SITES"}, "entries": {"10.1.0.0/16", line}})
		if !strings.Contains(body, want) || !strings.Contains(body, `name="entries" value="`+line+`"`) || !strings.Contains(body, `name="entries" value="10.1.0.0/16"`) || api.gone != "" {
			t.Errorf("%q: no %q, the lines are gone, or sent %q", line, want, api.gone)
		}
	}
	for form, want := range map[*url.Values]string{
		{"action": {"save"}, "new": {"1"}, "entries": {"10.0.0.0/8"}}:                     "Give the prefix list a name.",
		{"action": {"save"}, "new": {"1"}, "name": {"BRANCH"}, "entries": {"10.0.0.0/8"}}: "There is a prefix list of that name already.",
		{"action": {"save"}, "new": {"1"}, "name": {"EMPTY"}}:                             "Add an entry.",
	} {
		if body := post(*form); !strings.Contains(body, want) || api.gone != "" {
			t.Errorf("no %q, or sent %q", want, api.gone)
		}
	}
	post(url.Values{"action": {"delete"}, "name": {"BRANCH"}})
	if !strings.HasPrefix(api.gone, "DELETE /api/v1/prefix-lists/BRANCH") {
		t.Errorf("delete: %s", api.gone)
	}
}

func TestASPathAndCommunityListPages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	has := func(what, body string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", what, want)
			}
		}
	}
	has("the AS path lists", b.do("GET", "/routing-profiles/as-path-lists", nil, "").Body.String(), "<h1>AS Path Lists</h1>", `<a href="/routing-profiles/as-path-list?name=FROM-64512"><strong>FROM-64512</strong></a>`,
		`<span class="state down">deny</span> <code>_65010_</code>`, `<span class="state up">permit</span> <code>^64512_</code>`, "route map BY-MARK", "the provider", ">Add AS Path List</a>")
	has("an AS path list", b.do("GET", "/routing-profiles/as-path-list?name=FROM-64512", nil, "").Body.String(), "<h1>AS path list FROM-64512</h1>", `name="entries" value="deny _65010_"`, `name="entries" value="^64512_"`,
		"Used by: route map BY-MARK.")
	has("the community lists", b.do("GET", "/routing-profiles/community-lists", nil, "").Body.String(), "<h1>Community Lists</h1>", "<td>Standard</td>", "<td>Large, regular expressions</td>", "<code>65001:100 65001:200</code>",
		`<span class="state unused">unused</span>`)
	body := b.do("GET", "/routing-profiles/community-list?new=1", nil, "").Body.String()
	has("a new community list", body, "<h1>Add community list</h1>", `<select id="kind" name="kind" data-seg>`, `name="regex" value="1"`)
	post := func(path string, v url.Values) string {
		v.Set("csrf", csrf)
		return b.do("POST", path, v, own).Body.String()
	}
	post("/routing-profiles/as-path-list", url.Values{"action": {"save"}, "new": {"1"}, "name": {"CUSTOMERS"}, "comment": {"c"}, "entries": {"^65020_", "deny  _65021_ ", "permit ^65022$", ""}})
	if want := `PUT /api/v1/as-path-lists/CUSTOMERS {"name":"CUSTOMERS","comment":"c","entries":[{"action":"permit","value":"^65020_"},{"action":"deny","value":"_65021_"},{"action":"permit","value":"^65022$"}],"used_by":null}`; api.gone != want {
		t.Errorf("an AS path list: sent %s", api.gone)
	}
	post("/routing-profiles/community-list", url.Values{"action": {"save"}, "new": {"1"}, "name": {"SILVER"}, "kind": {"large"}, "regex": {"1"}, "entries": {"^65001:5:.*"}})
	if want := `PUT /api/v1/community-lists/SILVER {"name":"SILVER","comment":"","kind":"large","regex":true,"entries":[{"action":"permit","value":"^65001:5:.*"}],"used_by":null}`; api.gone != want {
		t.Errorf("a community list: sent %s", api.gone)
	}
	// The kind of a list that exists stays, whatever the form says.
	post("/routing-profiles/community-list", url.Values{"action": {"save"}, "name": {"GOLD"}, "kind": {"large"}, "entries": {"65001:300"}})
	if !strings.Contains(api.gone, `"kind":"standard"`) {
		t.Errorf("the kind of a list changed: %s", api.gone)
	}
	// A name, a name that is free, and an entry are asked for in words.
	api.gone = ""
	for form, want := range map[*url.Values]string{
		{"action": {"save"}, "new": {"1"}, "entries": {"^1_"}}:                         "Give the AS path list a name.",
		{"action": {"save"}, "new": {"1"}, "name": {"FROM-64512"}, "entries": {"^1_"}}: "There is an AS path list of that name already.",
		{"action": {"save"}, "new": {"1"}, "name": {"EMPTY"}}:                          "Add an entry.",
	} {
		if body := post("/routing-profiles/as-path-list", *form); !strings.Contains(body, want) || api.gone != "" {
			t.Errorf("no %q, or sent %q", want, api.gone)
		}
	}
	post("/routing-profiles/as-path-list", url.Values{"action": {"delete"}, "name": {"FROM-64512"}})
	if !strings.HasPrefix(api.gone, "DELETE /api/v1/as-path-lists/FROM-64512") {
		t.Errorf("delete: %s", api.gone)
	}
}

func TestClusterPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	me := map[string]any{"uuid": "cf61d42d-0000-4000-8000-000000000001", "name": "gw1", "addresses": []string{"172.30.103.11", "fd00::11"}}
	// By itself: the two steps of forming a cluster, and why the last join failed.
	api.cluster = map[string]any{"mode": "disabled", "me": me, "last_error": "the one-time password does <not> match"}
	body := b.do("GET", "/cluster", nil, "").Body.String()
	for _, want := range []string{`<a href="/cluster" aria-current="page">Cluster</a>`, "<h1>Management</h1>", `<nav class="tabs"`, "Disabled: not in a cluster", "<strong>gw1</strong>", "<code>fd00::11</code>",
		"the one-time password does &lt;not&gt; match", "Allow new member", `name="address"`, `minlength="8" maxlength="32"`, "8 to 32 characters", "The join replaces the configuration, the certificates and the admin accounts of this gateway"} {
		if !strings.Contains(body, want) {
			t.Errorf("by itself: the page lacks %q", want)
		}
	}
	post := func(v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", "/cluster", v, own)
	}
	// The password goes on as typed, spaces and all; it is never in a page.
	if w := post(url.Values{"action": {"establish"}, "password": {" correct horse battery "}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/cluster?done=establish" ||
		api.gone != `POST /api/v1/cluster {"action":"establish","address":"","fingerprint":"","keep":"","password":" correct horse battery "}` {
		t.Errorf("establish: %d %s", w.Code, api.gone)
	}
	if w := post(url.Values{"action": {"join"}, "password": {"correct horse battery"}, "address": {" 172.30.103.12 "}, "fingerprint": {" ab12-cd34-ef56-7890-abcd "}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/cluster" ||
		!strings.Contains(api.gone, `"address":"172.30.103.12"`) || !strings.Contains(api.gone, `"fingerprint":"ab12-cd34-ef56-7890-abcd"`) {
		t.Errorf("join: %d %s", w.Code, api.gone)
	}
	// What the gateway refuses is shown, with the address still in the form and no password.
	w := post(url.Values{"action": {"join"}, "password": {"correct horse battery"}, "address": {"192.0.2.1"}})
	if body := w.Body.String(); !strings.Contains(body, "is not a different address in the management network of this gateway") || !strings.Contains(body, `value="192.0.2.1"`) || strings.Contains(body, "correct horse") {
		t.Error("a refused join is not shown as it should be")
	}
	api.gone = ""
	if w := b.do("POST", "/cluster", url.Values{"action": {"leave"}}, own); w.Code != http.StatusForbidden || api.gone != "" {
		t.Errorf("without the form token: %d", w.Code)
	}
	// Awaiting the new member.
	api.cluster = map[string]any{"mode": "establish", "me": me, "until": time.Now().Add(10 * time.Minute).Unix()}
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, "This gateway waits for the new member until") || !strings.Contains(body, "<code>172.30.103.11</code> or <code>fd00::11</code>") ||
		!strings.Contains(body, `value="leave">Cancel</button>`) || strings.Contains(body, "Form a cluster") {
		t.Error("the page of a gateway that awaits a member")
	}
	// Joining: the page reloads by itself.
	api.cluster = map[string]any{"mode": "new-member", "me": me, "join_address": "172.30.103.12"}
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, "This gateway joins the cluster of 172.30.103.12") || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("the page of a gateway that is joining")
	}
	if strings.Contains(body, "cf61d42d") || strings.Contains(body, "UUID") {
		t.Error("the page shows a gateway UUID")
	}
	// Clustered: the other member, and whether it answers.
	peer := map[string]any{"uuid": "6a3f3c69-0000-4000-8000-000000000002", "name": "gw2", "addresses": []string{"172.30.103.12"}}
	api.cluster = map[string]any{"mode": "clustered", "me": me, "peer": peer, "peer_ok": true, "peer_seen": time.Now().Add(-5 * time.Second).Unix(), "peer_release": "0.28.0"}
	body = b.do("GET", "/cluster", nil, "").Body.String()
	for _, want := range []string{"the other member", `<span class="state up" role="img" title="heard `, "<td><strong>gw2</strong>", "<h2>Cluster status</h2>", "<strong>Heartbeat</strong>", "<strong>Software version</strong>", "0.28.0 on the other member", "Leave the cluster"} {
		if !strings.Contains(body, want) {
			t.Errorf("clustered: the page lacks %q", want)
		}
	}
	if strings.Contains(body, `http-equiv="refresh"`) || strings.Contains(body, "Form a cluster") {
		t.Error("a clustered gateway offers a join or reloads by itself")
	}
	// The configuration: the same on both, sent, not taken, and both changed.
	if !strings.Contains(body, `<span class="state up" role="img" title="the same on both"`) || strings.Contains(body, "keep-mine") {
		t.Error("two members in step are not shown as such")
	}
	api.cluster["revision"], api.cluster["peer_revision"], api.cluster["sync_action"], api.cluster["sync_result"] = 12, 12, "push", "applied on gw2"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, `the same on both`) {
		t.Error("a configuration that was sent and applied is not shown")
	}
	api.cluster["sync_result"] = "the other gateway refused: label <OUT-0002> has no interface"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, `<span class="state down">not taken by the other member</span>`) || !strings.Contains(body, "label &lt;OUT-0002&gt; has no interface") {
		t.Error("a configuration the other member refused is not shown")
	}
	api.cluster["peer_revision"], api.cluster["sync_action"], api.cluster["sync_result"] = 13, "conflict", ""
	body = b.do("GET", "/cluster", nil, "").Body.String()
	for _, want := range []string{`<span class="state down">both changed</span>`, "The gateway does not merge the changes", `value="keep-mine">Keep gw1's configuration<`, `value="keep-theirs">Keep gw2's configuration<`} {
		if !strings.Contains(body, want) {
			t.Errorf("conflict: the page lacks %q", want)
		}
	}
	if w := post(url.Values{"action": {"keep-theirs"}, "sure": {"1"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/cluster?done=theirs" ||
		api.gone != `POST /api/v1/cluster {"action":"resolve","address":"","fingerprint":"","keep":"theirs","password":""}` {
		t.Errorf("keep theirs: %d %s", w.Code, api.gone)
	}
	if body := b.do("GET", "/cluster?done=mine", nil, "").Body.String(); !strings.Contains(body, "This gateway sends it to the other member now") {
		t.Error("no notice after the choice")
	}
	// The certificates, in the same terms; with the configuration in
	// conflict as well there is one choice, for both.
	api.cluster["pki_revision"], api.cluster["peer_pki_revision"], api.cluster["pki_action"] = 4, 5, "conflict"
	body = b.do("GET", "/cluster", nil, "").Body.String()
	if !strings.Contains(body, "for the configuration and the certificates together") || strings.Contains(body, "s certificates<") {
		t.Error("configuration and certificates both in conflict: not one choice")
	}
	api.cluster["sync_action"] = "in-step"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, `value="keep-mine">Keep gw1's certificates<`) || strings.Contains(body, "s configuration<") {
		t.Error("certificates in conflict: the choice is not offered")
	}
	api.cluster["pki_action"], api.cluster["pki_result"] = "push", "the other gateway refused: the PKI was not taken: no"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, "did not accept the certificates of this gateway") {
		t.Error("certificates the other member refused are not shown")
	}
	api.cluster["pki_result"] = "taken on gw2"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); strings.Contains(body, "Last sent") || strings.Contains(body, "did not accept") {
		t.Error("certificates that were sent are not shown")
	}
	// The admin accounts: not compared until both know theirs, then in the same terms.
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, "<td><strong>Admin accounts</strong></td>") || strings.Contains(body, "s accounts<") {
		t.Error("the accounts are not shown, or a choice is offered with nothing to choose")
	}
	api.cluster["accounts_known"], api.cluster["accounts_revision"], api.cluster["peer_accounts_revision"], api.cluster["accounts_action"] = true, 3, 4, "conflict"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, `value="keep-theirs">Keep gw2's accounts<`) {
		t.Error("accounts in conflict: the choice is not offered")
	}
	api.cluster["accounts_action"], api.cluster["accounts_result"] = "push", "taken on gw2"
	api.cluster["sync_action"], api.cluster["pki_action"], api.cluster["pki_result"] = "conflict", "in-step", ""
	// An admin who is no superuser sees the conflict and cannot choose.
	api.role = "admin"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, "both changed") || strings.Contains(body, "keep-mine") || !strings.Contains(body, "A superuser must select") {
		t.Error("the choice is offered to an admin who may not make it")
	}
	api.role = "superuser"
	api.cluster["peer_ok"], api.cluster["peer_detail"] = false, "dial tcp 172.30.103.12:12001: connection refused"
	if body := b.do("GET", "/cluster", nil, "").Body.String(); !strings.Contains(body, `<span class="state down">does not answer</span>`) || !strings.Contains(body, "connection refused") {
		t.Error("a member that does not answer is not shown as such")
	}
	if w := post(url.Values{"action": {"leave"}, "sure": {"1"}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/cluster?done=left" {
		t.Errorf("leave: %d", w.Code)
	}
}

func TestGatewaySwitch(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	// A gateway by itself has no Gateway field.
	if body := b.do("GET", "/vpn", nil, "").Body.String(); strings.Contains(body, `action="/gateway"`) {
		t.Error("a gateway by itself offers a choice of gateway")
	}
	api.members = []map[string]any{{"uuid": "uuid-1", "name": "gw1", "own": true}, {"uuid": "uuid-2", "name": "gw<2>"}}
	api.editing = "uuid-1"
	body := b.do("GET", "/routing/bgp?vr=VR-01", nil, "").Body.String()
	for _, want := range []string{`<form class="gwbar" method="post" action="/gateway">`, `name="back" value="/routing/bgp?vr=VR-01"`,
		`value="uuid-1" aria-pressed="true">gw1</button>`, `value="uuid-2" aria-pressed="false">gw&lt;2&gt;</button>`} {
		if !strings.Contains(body, want) {
			t.Errorf("in a cluster the page lacks %q", want)
		}
	}
	// Choosing the other member comes back to the same page, which says
	// plainly whose values it now shows.
	w := b.do("POST", "/gateway", url.Values{"csrf": {csrf}, "gateway": {"uuid-2"}, "back": {"/routing/bgp?vr=VR-01"}}, own)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/routing/bgp?vr=VR-01" || api.editing != "uuid-2" {
		t.Fatalf("%d %s %s", w.Code, w.Header().Get("Location"), api.editing)
	}
	body = b.do("GET", "/vpn", nil, "").Body.String()
	for _, want := range []string{`<form class="gwbar other"`, "are those of <strong>gw&lt;2&gt;</strong>", "are those of gw1. You are logged in to gw1.", `value="uuid-2" aria-pressed="true"`} {
		if !strings.Contains(body, want) {
			t.Errorf("editing the other member: the page lacks %q", want)
		}
	}
	// The ports are this gateway's hardware: not shown beside the other member's addresses.
	// The status follows the choice too, and says whose it is and how old (D173).
	if body := b.do("GET", "/status", nil, "").Body.String(); !strings.Contains(body, "This is the status of gw&lt;2&gt;</strong>") || !strings.Contains(body, "7 seconds ago") {
		t.Error("the other member's status is not marked as such")
	}
	if body := b.do("GET", "/interfaces", nil, "").Body.String(); strings.Contains(body, "<h2>Interfaces and VLANs</h2>") || strings.Contains(body, "enX1") || !strings.Contains(body, "labels on gw&lt;2&gt; itself") || !strings.Contains(body, "on gw&lt;2&gt;</span>") {
		t.Error("the other member's addresses are shown beside this gateway's ports")
	}
	// It never sends the browser to another site, and needs the form token.
	for _, bad := range []string{"https://example.org/", "//example.org/", "status"} {
		if w := b.do("POST", "/gateway", url.Values{"csrf": {csrf}, "gateway": {"uuid-1"}, "back": {bad}}, own); w.Header().Get("Location") != "/status" {
			t.Errorf("back=%q leads to %q", bad, w.Header().Get("Location"))
		}
	}
	api.editing = "uuid-2"
	if w := b.do("POST", "/gateway", url.Values{"gateway": {"uuid-1"}, "back": {"/vpn"}}, own); w.Code != http.StatusForbidden || api.editing != "uuid-2" {
		t.Errorf("without the form token: %d", w.Code)
	}
}

func TestManagementPages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	// The first tab lists every interface of the gateway. The first
	// management interface is ticked and fixed, a further one can be
	// unticked, a free one can be ticked, and one in use for something
	// else is shown with where it is and cannot be ticked.
	body := b.do("GET", "/management/interface", nil, "").Body.String()
	for _, want := range []string{`<svg class="icon"><use href="#i-ports"/></svg>Management</a>`, `href="/management/names"`, `<nav class="tabs"`, `href="/management/address"`, `href="/management/routes"`,
		`<input type="checkbox" checked disabled aria-label="enX0 is the first management interface">`,
		`<input type="checkbox" name="device" value="enX8" checked aria-label="enX8 is a management interface"></label>`,
		`<input type="checkbox" name="device" value="enX9" aria-label="Make enX9 a management interface">`,
		`<input type="checkbox" disabled aria-label="enX1 is in use">`, `<span class="chip out">OUT-0001</span>`, "outside (VR-OUT-0001)", "unused"} {
		if !strings.Contains(body, want) {
			t.Errorf("the interfaces tab lacks %q", want)
		}
	}
	if strings.Contains(body, `value="enX1"`) || strings.Contains(body, `value="enX0"`) {
		t.Error("an interface that is in use, or the first management interface, can be ticked")
	}
	w := b.do("POST", "/management/interface", url.Values{"csrf": {csrf}, "device": {"enX8", "enX9"}}, own)
	if want := `PUT /api/v1/system/interfaces {"devices":["enX8","enX9"]}`; w.Code != http.StatusOK || strings.TrimSpace(api.gone) != want || !strings.Contains(w.Body.String(), "now in the management network") {
		t.Errorf("%d sent:\n%s", w.Code, api.gone)
	}
	// The IP Address tab lists the management interfaces with what they
	// have; the name leads to the interface's own page (D178).
	body = b.do("GET", "/management/address", nil, "").Body.String()
	for _, want := range []string{`<a href="/management/address/edit?if=Mgmt"><strong><code>enX0</code></strong></a>`, "<code>172.30.10.111/24</code>", "as the system has it",
		`<a href="/management/address/edit?if=Mgmt-02"><strong><code>enX8</code></strong></a>`, "<code>10.31.5.12/24</code>", `<span class="chip">HTTPS</span>`, `<span class="chip">SSH</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the address tab lacks %q", want)
		}
	}
	if strings.Contains(body, `name="addresses"`) || strings.Contains(body, "enX1") {
		t.Error("the list has fields, or lists an interface that is no management interface")
	}
	// The interface's page: address and mask, no default gateway, and a
	// tick box for each management service.
	body = b.do("GET", "/management/address/edit?if=Mgmt-02", nil, "").Body.String()
	for _, want := range []string{`<div class="listbox" data-listbox data-name="addresses"`, `<input type="text" name="addresses" value="10.31.5.12/24"`, `<input type="text" name="addresses" value=""`, `data-lb="add"`, `data-lb="del"`, `data-lb="up"`, `data-lb="down"`,
		`<input type="checkbox" name="service" value="https" checked>`, `<input type="checkbox" name="service" value="ssh" checked>`, `<input type="checkbox" name="service" value="ping" checked>`,
		"<strong>SNMP</strong>", `<input type="hidden" name="if" value="Mgmt-02">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the interface page lacks %q", want)
		}
	}
	if strings.Contains(body, `name="gw4"`) || strings.Contains(body, "All management interfaces") || strings.Contains(body, "default gateway is set on") {
		t.Error("the interface page asks for a default gateway")
	}
	if body := b.do("GET", "/management/address/edit?if=OUT-0001", nil, "").Body.String(); !strings.Contains(body, "not a management interface of this gateway") {
		t.Error("a data interface has a management page")
	}
	// Saving sends that interface alone: address with mask, and the services ticked.
	w = b.do("POST", "/management/address/edit", url.Values{"csrf": {csrf}, "if": {"Mgmt-02"}, "addresses": {" 10.31.5.12/255.255.255.0 ", "fd00:31:5::12/64", ""}, "service": {"https"}}, own)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "the gateway asks you to confirm that you can still reach it") {
		t.Fatalf("%d", w.Code)
	}
	if want := `PUT /api/v1/system {"addresses":["10.31.5.12/24","fd00:31:5::12/64"],"allow":["https"],"label":"Mgmt-02","part":"interface"}`; strings.TrimSpace(api.gone) != want {
		t.Errorf("sent:\n%s\nwant:\n%s", api.gone, want)
	}
	// The routes tab: a table, three blank lines, a line emptied is a route removed.
	body = b.do("GET", "/management/routes", nil, "").Body.String()
	for _, want := range []string{`name="gw4" type="text" inputmode="decimal" value="172.30.10.1"`, "Default gateway", `name="rt_net_0" type="text" value="10.99.0.0"`, `<option value="16" selected>255.255.0.0  (/16)</option>`, `name="rt_gw_0" type="text" value="172.30.10.9"`, `name="rt_net_3"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the routes tab lacks %q", want)
		}
	}
	if strings.Contains(body, `name="rt_net_4"`) {
		t.Error("more blank route lines than offered")
	}
	w = b.do("POST", "/management/routes", url.Values{"csrf": {csrf}, "gw4": {"172.30.10.1"}, "gw6": {""},
		"rt_net_0": {"10.99.0.0"}, "rt_mask_0": {"16"}, "rt_gw_0": {"172.30.10.9"}, "rt_note_0": {"the monitoring network"},
		"rt_net_1": {""}, "rt_mask_1": {"24"}, "rt_gw_1": {""}, "rt_note_1": {""},
		"rt_net_2": {"fd00:98::/48"}, "rt_mask_2": {"24"}, "rt_gw_2": {"fd00::9"}, "rt_note_2": {""}}, own)
	if want := `PUT /api/v1/system {"gateways":["172.30.10.1"],"part":"routes","static_routes":[{"destination":"10.99.0.0/16","gateway":"172.30.10.9","comment":"the monitoring network"},{"destination":"fd00:98::/48","gateway":"fd00::9","comment":""}]}`; w.Code != http.StatusOK || strings.TrimSpace(api.gone) != want {
		t.Errorf("%d sent:\n%s", w.Code, api.gone)
	}
	// Host name and DNS: the fourth tab; the servers are a list, the first
	// is the primary one (D179).
	body = b.do("GET", "/management/names", nil, "").Body.String()
	for _, want := range []string{`name="hostname" type="text" value="gw1"`, `<nav class="tabs"`, `<a href="/management/names" aria-current="page">Host Name and DNS</a>`, `data-name="dns_servers"`,
		`<input type="text" name="dns_servers" value="172.31.10.31"`, `<input type="text" name="dns_servers" value=""`, `<input type="text" name="dns_search" value="lab.example"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the names page lacks %q", want)
		}
	}
	w = b.do("POST", "/management/names", url.Values{"csrf": {csrf}, "hostname": {"gw-one"}, "dns_servers": {"172.31.10.41", "", "172.31.10.31"}, "dns_search": {"lab.example", "b.example", ""}}, own)
	if want := `PUT /api/v1/system {"dns_search":["lab.example","b.example"],"dns_servers":["172.31.10.41","172.31.10.31"],"hostname":"gw-one","part":"names"}`; w.Code != http.StatusOK || strings.TrimSpace(api.gone) != want {
		t.Errorf("%d sent:\n%s", w.Code, api.gone)
	}
	// Problems of the candidate are shown, as on every form.
	api.problems = []string{"Management: default route 10.31.0.1 is not in a subnet of the management interface"}
	if body := b.do("POST", "/management/routes", url.Values{"csrf": {csrf}, "gw4": {"10.31.0.1"}}, own).Body.String(); !strings.Contains(body, "not in a subnet of the management interface") {
		t.Error("a problem of the candidate is not shown")
	}
}

func TestListBox(t *testing.T) {
	for in, want := range map[string]string{
		"10.10.10.10/255.255.255.0": "10.10.10.10/24", " 10.0.0.1/255.255.255.252 ": "10.0.0.1/30", "10.0.0.1/24": "10.0.0.1/24",
		"10.0.0.1/255.0.255.0": "10.0.0.1/255.0.255.0", "fd00::1/64": "fd00::1/64", "10.0.0.1": "10.0.0.1", "x/255.255.255.0": "x/255.255.255.0",
		"10.0.0.1/0.0.0.0": "10.0.0.1/0", "10.0.0.1/255.255.255.255": "10.0.0.1/32",
	} {
		if got := toCIDR(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	// What an admin typed cannot leave its field, and a reader gets no bar.
	box := string(listBox("addresses", "IP address", []string{`"><script>`}, true))
	if strings.Contains(box, "<script>") || !strings.Contains(box, `data-lb="add"`) || strings.Count(box, ` name="addresses"`) != 2 {
		t.Errorf("%s", box)
	}
	if strings.Contains(box, "placeholder") {
		t.Error("an empty line holds an example")
	}
	box = string(listBox("addresses", "IP address", "10.0.0.1/24\n10.0.0.2/24", false))
	if strings.Contains(box, "data-lb") || strings.Contains(box, "lb-pick") || strings.Count(box, " readonly>") != 2 {
		t.Errorf("%s", box)
	}
}

// A VLAN is made on an Ethernet interface, with its number and type, and is
// then an interface that takes a label (D189).
func TestVLANInterfaces(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/interfaces", nil, "").Body.String()
	for _, want := range []string{`href="/interfaces/vlan">Add VLAN</a>`, `<a href="/interfaces/edit?port=enX1.2011"><strong><code>enX1.2011</code></strong></a>`, "VLAN 2011 on <code>enX1</code>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the list lacks %q", want)
		}
	}
	// The form: every Ethernet interface but the management one and the VLANs.
	body = b.do("GET", "/interfaces/vlan", nil, "").Body.String()
	for _, want := range []string{"<h1>Add VLAN</h1>", `<option value="enX1">enX1</option>`, `name="vlan"`, `<option value="out">Outside`, `<option value="in" selected>Inside`} {
		if !strings.Contains(body, want) {
			t.Errorf("the form lacks %q", want)
		}
	}
	if strings.Contains(body, `value="enX0"`) || strings.Contains(body, `value="enX1.2011"`) {
		t.Error("a VLAN is offered on the management interface or on a VLAN")
	}
	post := func(v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", "/interfaces/vlan", v, own)
	}
	for _, bad := range []string{"", "0", "4095", "x"} {
		api.gone = ""
		if body := post(url.Values{"port": {"enX1"}, "vlan": {bad}, "type": {"out"}}).Body.String(); !strings.Contains(body, "1 to 4094") || api.gone != "" {
			t.Errorf("VLAN number %q was taken", bad)
		}
	}
	if body := post(url.Values{"port": {"enX9"}, "vlan": {"10"}, "type": {"in"}}).Body.String(); !strings.Contains(body, "no Ethernet interface named enX9") {
		t.Error("a refusal is not shown")
	}
	// Made: on to its page, where the labels of its type are offered.
	w := post(url.Values{"port": {"enX1"}, "vlan": {" 2011 "}, "type": {"out"}})
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/interfaces/edit?port=enX1.2011&type=out" || api.gone != `POST /api/v1/vlans {"device":"enX1","vlan":2011}` {
		t.Fatalf("%d %s, sent %s", w.Code, w.Header().Get("Location"), api.gone)
	}
	body = b.do("GET", "/interfaces/edit?port=enX1.2011&type=out", nil, "").Body.String()
	for _, want := range []string{"<h1>Interface enX1.2011</h1>", "VLAN 2011 on <code>enX1</code>", `<option value="OUT-0001">Outside (OUT-0001), configured, not on an interface</option>`, `value="delete-vlan"`, `<input type="hidden" name="type" value="out">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of the new VLAN lacks %q", want)
		}
	}
	if strings.Contains(body, "Inside (IN-") {
		t.Error("an Outside VLAN is offered an Inside label")
	}
	// A label another interface carries is not offered (D193); its own is.
	api.label = "OUT-0001"
	if body := b.do("GET", "/interfaces/edit?port=enX1.2011&type=out", nil, "").Body.String(); strings.Contains(body, `value="OUT-0001"`) || !strings.Contains(body, `<option value="OUT-0002">Outside (OUT-0002)</option>`) || strings.Contains(body, "OUT-0003") {
		t.Error("a label that is on another interface is offered")
	}
	if body := b.do("GET", "/interfaces/edit?port=enX1", nil, "").Body.String(); !strings.Contains(body, `<option value="OUT-0001" selected>Outside (OUT-0001)</option>`) || strings.Count(body, "<option value=\"OUT-") != 2 || strings.Count(body, "<option value=\"IN-") != 1 {
		t.Error("an interface is not offered the label it carries")
	}
	api.label = ""
	// Without a label it can be deleted; with one, the label goes first.
	w = b.do("POST", "/interfaces/edit", url.Values{"csrf": {csrf}, "port": {"enX1.2011"}, "action": {"delete-vlan"}}, own)
	if w.Header().Get("Location") != "/interfaces?done=vlan" || api.gone != "DELETE /api/v1/vlans/enX1.2011" {
		t.Fatalf("%s, sent %s", w.Header().Get("Location"), api.gone)
	}
	api.vlanLabel = "OUT-0004"
	if body := b.do("GET", "/interfaces/edit?port=enX1.2011", nil, "").Body.String(); strings.Contains(body, "delete-vlan") || !strings.Contains(body, `<option value="OUT-0004" selected>Outside (OUT-0004)</option>`) {
		t.Error("a VLAN with a label can be deleted, or its label is not shown")
	}
}

// Tunnel Interfaces have their own page under Network, Interfaces (D190).
func TestTunnelInterfacesPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/interfaces/tunnel", nil, "").Body.String()
	for _, want := range []string{"<h1>Tunnel Interfaces</h1>", `<details class="branch" data-menu="interfaces" open>`, `<a class="leaf" href="/interfaces">Ethernet</a>`,
		`<a class="leaf" href="/interfaces/tunnel" aria-current="page">Tunnel</a>`, `<span class="chip tun">TUN-0001</span>`, "site-b", `<span class="state unused">unused</span>`, `href="/interfaces/tunnel/add">Add Tunnel Interface</a>`, "<th>Comment</th>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if vpn := b.do("GET", "/vpn", nil, "").Body.String(); strings.Contains(vpn, `action="/tunnels"`) {
		t.Error("the VPN Connections page still has the Tunnel Interfaces")
	}
	// The list has no form and no button in its lines: adding has its own
	// page, and deleting is on the interface's page.
	if strings.Contains(body, "<form class=\"inline\"") || strings.Contains(body, `name="addresses"`) || strings.Contains(body, `value="delete"`) {
		t.Error("the list has a form or a Delete button")
	}
	if add := b.do("GET", "/interfaces/tunnel/add", nil, "").Body.String(); !strings.Contains(add, "<h1>Add Tunnel Interface</h1>") || !strings.Contains(add, `name="id" type="text" inputmode="numeric" maxlength="4" value="3"`) || !strings.Contains(add, `value="add">Add</button>`) || strings.Contains(add, `value="delete"`) {
		t.Error("the Add Tunnel Interface page is not as it should be")
	}
	// Tags on Tunnel Interfaces and Virtual Routers (D203).
	if edit := b.do("GET", "/interfaces/tunnel/edit?id=2&tab=tags", nil, "").Body.String(); !strings.Contains(edit, `data-tab="tags" formnovalidate aria-current="page">Tags`) || !strings.Contains(edit, `<div class="panel" data-panel="ip" hidden>`) || !strings.Contains(edit, `data-tab="ip"`) {
		t.Error("the Tunnel Interface's page has no Tags tab, or it does not open")
	}
	if list := b.do("GET", "/interfaces/tunnel?tag=prod", nil, "").Body.String(); !strings.Contains(list, "The list shows only the Tunnel Interfaces with the tag") || strings.Contains(list, "TUN-0001") {
		t.Error("the list of Tunnel Interfaces is not narrowed to the tag")
	}
	if vr := b.do("GET", "/routing/vr?name=VR-01&tab=tags", nil, "").Body.String(); !strings.Contains(vr, `value="vr-tags">Save</button>`) {
		t.Error("the Virtual Router's page has no Tags tab")
	}
	if list := b.do("GET", "/routing?tag=prod", nil, "").Body.String(); !strings.Contains(list, "The list shows only the Virtual Routers with the tag") || !strings.Contains(list, "No Virtual Router has that tag") {
		t.Error("the list of Virtual Routers is not narrowed to the tag")
	}
	// A VPN Connection has its tags on a Tags tab too, whether or not a tag exists yet.
	if vpn := b.do("GET", "/vpn/edit", nil, "").Body.String(); !strings.Contains(vpn, `data-tab="tags"`) || !strings.Contains(vpn, `<div class="panel" data-panel="tags" hidden>`) || strings.Contains(vpn, `<legend><svg class="icon" aria-hidden="true"><use href="#i-info"/></svg>Notes</legend>`) {
		t.Errorf("the VPN Connection's page has no Tags tab: tab %v, panel %v, notes %v, length %d", strings.Contains(vpn, `data-tab="tags"`), strings.Contains(vpn, `data-panel="tags"`), strings.Contains(vpn, `<legend><svg class="icon" aria-hidden="true"><use href="#i-info"/></svg>Notes</legend>`), len(vpn))
	}
	// The name leads to the interface's own page (D191).
	if !strings.Contains(body, `<a href="/interfaces/tunnel/edit?id=1"><span class="chip tun">TUN-0001</span></a>`) {
		t.Error("the name of a Tunnel Interface is no link")
	}
	body = b.do("GET", "/interfaces/tunnel/edit?id=2", nil, "").Body.String()
	for _, want := range []string{"<h1>Interface TUN-0002</h1>", `<option selected>VR-01</option>`, `name="comment"`, `name="addresses"`, `value="save">Save</button>`, `value="delete"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of TUN-0002 lacks %q", want)
		}
	}
	if body := b.do("GET", "/interfaces/tunnel/edit?id=1", nil, "").Body.String(); strings.Contains(body, `value="delete"`) || !strings.Contains(body, "VPN Connection site-b") {
		t.Error("a Tunnel Interface in use can be deleted, or its VPN Connection is not named")
	}
	if w := b.do("GET", "/interfaces/tunnel/edit?id=99", nil, ""); w.Code != http.StatusSeeOther {
		t.Errorf("a Tunnel Interface that does not exist has a page: %d", w.Code)
	}
	if w := b.do("POST", "/tunnels", url.Values{"csrf": {csrf}, "action": {"save"}, "id": {"2"}, "virtual_router": {"VR-01"}, "comment": {"spare"}}, own); w.Header().Get("Location") != "/interfaces/tunnel?done=saved" || api.gone != "PUT 2" {
		t.Fatalf("%s, sent %s", w.Header().Get("Location"), api.gone)
	}
	w := b.do("POST", "/tunnels", url.Values{"csrf": {csrf}, "action": {"add"}, "id": {"7"}, "virtual_router": {"VR-01"}, "addresses": {"169.254.7.1/255.255.255.252"}}, own)
	if w.Header().Get("Location") != "/interfaces/tunnel?done=saved" || api.gone != "PUT 7" {
		t.Fatalf("%s, sent %s", w.Header().Get("Location"), api.gone)
	}
}

// The Overview has a filter box that narrows every list to the lines that
// hold what was typed, in any field (D204).
// The Overview says what the watchdog did in the last day and what it left
// to an admin, and warns when the watchdog does not run (D315).
func TestOverviewWatch(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	b.in()
	f.watch = map[string]any{"running": true,
		"events":   []map[string]any{{"at": "2026-11-29T23:51:59Z", "what": "roswell-ike-VR-OUT-0004.service", "did": "restarted", "why": "it did not answer for 45 seconds"}},
		"problems": []map[string]any{{"what": "frr.service", "text": "restarted 3 times in the last hour; left to an admin", "since": "2026-11-29T23:00:00Z"}}}
	body := b.do("GET", "/status?tab=watchdog", nil, "").Body.String()
	for _, want := range []string{"<h2>Watchdog</h2>", "<code>roswell-ike-VR-OUT-0004.service</code>", "it did not answer for 45 seconds", "<strong>frr.service</strong> restarted 3 times"} {
		if !strings.Contains(body, want) {
			t.Errorf("the Overview lacks %q", want)
		}
	}
	if strings.Contains(body, "The watchdog is not running") {
		t.Error("a running watch is said not to run")
	}
	f.watch = map[string]any{"running": false}
	body = b.do("GET", "/status", nil, "").Body.String()
	if !strings.Contains(body, "The watchdog is not running") || strings.Contains(body, "<h2>Watchdog</h2>") {
		t.Error("a watch that does not run is not warned of")
	}
}

// What expires soon or has expired is warned of at the top of the
// Overview, with the other member's name for its own certificates (D317).
func TestOverviewExpiry(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	b.in()
	body := b.do("GET", "/status", nil, "").Body.String()
	if strings.Contains(body, "expires on") || strings.Contains(body, "expired on") {
		t.Error("an expiry is warned of with nothing expiring")
	}
	soon := time.Now().Add(10*24*time.Hour + time.Hour).UTC()
	f.expiry = []map[string]any{
		{"kind": "web certificate", "member": "roswell-gw2", "at": "2026-11-29T12:00:00Z", "expired": true},
		{"kind": "certificate", "name": "cp-gw1", "at": soon.Format(time.RFC3339)},
	}
	body = b.do("GET", "/status", nil, "").Body.String()
	for _, want := range []string{
		"<strong>The web certificate of roswell-gw2 is expired</strong> (on 2026-11-29).",
		"<strong>Certificate cp-gw1 expires in 10 days</strong> (on " + soon.Local().Format("2006-01-02") + ").",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the Overview lacks %q", want)
		}
	}
}

// The history (D318): the running configuration and the kept ones, who
// made each run; a kept one compared with the running one; loaded into
// the candidate by those who may change the configuration.
func TestHistoryPage(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	f.text = "schema_version: 1\n"
	csrf := b.in()
	body := b.do("GET", "/changes/history", nil, "").Body.String()
	for _, want := range []string{"<h1>History</h1>", "<td>7</td>", "bob", "(running)", "<td>6</td>", "alice",
		`href="/changes/history/20261130T110000.000000000Z"`, `action="/changes/history/20261130T110000.000000000Z/load"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the History page lacks %q", want)
		}
	}
	body = b.do("GET", "/changes/history/20261130T110000.000000000Z", nil, "").Body.String()
	if !strings.Contains(body, "VR-02") || !strings.Contains(body, `class="diff"`) {
		t.Errorf("the comparison lacks the revision's lines:\n%s", body)
	}
	body = b.do("POST", "/changes/history/20261130T110000.000000000Z/load", url.Values{"csrf": {csrf}}, own).Body.String()
	if f.loaded != "20261130T110000.000000000Z" || !strings.Contains(body, "is now the candidate configuration") || !strings.Contains(body, "<h2>Pending changes</h2>") {
		t.Errorf("loading: %q\n%s", f.loaded, body)
	}
	f.role = "read-only"
	if body := b.do("GET", "/changes/history", nil, "").Body.String(); strings.Contains(body, "/load\"") {
		t.Error("a read-only admin is offered to load a revision")
	}
}

// The Logs page (D319): the audit record, the IKE daemons' and the
// system's logs, for every role, the auditor's included.
func TestLogsPage(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	b.in()
	if w := b.do("GET", "/logs", nil, ""); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/logs/audit" {
		t.Fatalf("/logs: %d %s", w.Code, w.Header().Get("Location"))
	}
	body := b.do("GET", "/logs/audit?lines=50&contains=commit", nil, "").Body.String()
	for _, want := range []string{"<h1>Logs</h1>", `<a href="/logs/audit" aria-current="page">Audit</a>`, `<a href="/logs/ike">IKE</a>`, `<a href="/logs/system">System</a>`,
		"alice: commit: &lt;done&gt;", `name="contains" type="text" value="commit"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the Logs page lacks %q", want)
		}
	}
	if f.gone != `POST /api/v1/troubleshooting/audit-log {"contains":"commit","lines":50}` {
		t.Errorf("asked %s", f.gone)
	}
	body = b.do("GET", "/logs/ike?interface=OUT-0001", nil, "").Body.String()
	if !strings.Contains(body, "received packet") {
		t.Errorf("the IKE log is not shown:\n%s", body)
	}
	f.role = "auditor"
	body = b.do("GET", "/logs/system", nil, "").Body.String()
	if !strings.Contains(body, "<h1>Logs</h1>") || !strings.Contains(body, `href="/logs"`) {
		t.Errorf("an auditor cannot see the logs:\n%s", body)
	}
}

// Management › Syslog (D319): up to two servers, each with its transport,
// port, and for TLS the trusted CA and the name the certificate carries.
func TestSyslogPage(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/management/syslog", nil, "").Body.String()
	for _, want := range []string{`<a href="/management/syslog" aria-current="page">Syslog</a>`, `name="address1"`, `name="address2"`, "<option>lab-ca</option>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	w := b.do("POST", "/management/syslog", url.Values{"csrf": {csrf}, "enabled": {"1"}, "address1": {" logs.lab.test "}, "transport1": {"tls"},
		"port1": {""}, "trusted_ca1": {"lab-ca"}, "name1": {""}, "address2": {""}, "transport2": {"udp"}}, own)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	got, _ := json.Marshal(f.syslog)
	if string(got) != `{"enabled":true,"servers":[{"address":"logs.lab.test","transport":"tls","trusted_ca":"lab-ca"}]}` {
		t.Errorf("saved %s", got)
	}
	if w := b.do("POST", "/management/syslog", url.Values{"csrf": {csrf}, "enabled": {"1"}, "address1": {"a.test"}, "transport1": {"tcp"}, "port1": {"many"}}, own); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "The port must be a number") {
		t.Errorf("a port that is no number: %d", w.Code)
	}
}

// A revision that sends the backups elsewhere asks for the account's
// password on the page it was loaded from (D361).
func TestLoadingARevisionAsksThePassword(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	csrf := b.in()
	f.askPassword = true
	const path = "/changes/history/20261130T110000.000000000Z/load"
	body := b.do("POST", path, url.Values{"csrf": {csrf}}, own).Body.String()
	if f.loaded != "" || !strings.Contains(body, `action="`+path+`"`) || !strings.Contains(body, `name="password"`) {
		t.Errorf("no form for the password (loaded %q)", f.loaded)
	}
	if b.do("POST", path, url.Values{"csrf": {csrf}, "password": {"my password"}}, own); f.loaded == "" {
		t.Error("not loaded with the password")
	}
}

// System › Backups (D320): the settings, the gateway's public keys, the
// server's keys read and one pinned, a test and a backup now; for a
// superuser alone.
func TestBackupsPage(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/system/backups", nil, "").Body.String()
	for _, want := range []string{"<h1>Maintenance</h1>", `<a href="/system/backups" aria-current="page">Backups</a>`, "ssh-ed25519 AAAAgw roswell@gw1", "ssh-ed25519 AAAAgw2 roswell@gw2", "roswell-gw2",
		"Permission denied (publickey).", `name="server"`, `name="passphrase"`, `value="scan"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	form := url.Values{"csrf": {csrf}, "enabled": {"1"}, "server": {"backup.lab.test"}, "port": {""}, "user": {"roswell"}, "directory": {"/srv/b"},
		"host_key": {""}, "schedule": {"weekly"}, "weekday": {"sunday"}, "time": {"02:30"}, "passphrase": {"a-passphrase-of-the-backups"}, "password": {"my password"}}
	form.Set("do", "scan")
	body = b.do("POST", "/system/backups", form, own).Body.String()
	if strings.Contains(body, "my password") {
		t.Error("the account's password is sent back in the page")
	}
	if !strings.Contains(body, "SHA256:abcdef") || !strings.Contains(f.gone, `"server":"backup.lab.test"`) {
		t.Errorf("scan: %s\n%s", f.gone, body)
	}
	form.Set("do", "pin")
	form.Set("pin", "ssh-ed25519 AAAAhost")
	if w := b.do("POST", "/system/backups", form, own); w.Code != http.StatusSeeOther {
		t.Fatalf("pin: %d %s", w.Code, w.Body.String())
	}
	if f.backups["password"] != "my password" || f.backups["host_key"] != "ssh-ed25519 AAAAhost" || f.backups["weekday"] != "sunday" || f.backups["passphrase"] != "a-passphrase-of-the-backups" {
		t.Errorf("saved %v", f.backups)
	}
	form.Del("pin")
	form.Set("do", "test")
	if body := b.do("POST", "/system/backups", form, own).Body.String(); !strings.Contains(body, "Permission denied (publickey).") {
		t.Errorf("test: %s", body)
	}
	f.role = "admin"
	if body := b.do("GET", "/system/backups", nil, "").Body.String(); strings.Contains(body, `value="scan"`) || !strings.Contains(body, "Only a superuser") {
		t.Error("an admin is offered the form")
	}
}

// A failed backup is warned of on the Overview (D320).
func TestOverviewBackup(t *testing.T) {
	b, f, _ := newBrowser(t, true)
	b.in()
	f.overBackup = map[string]any{"attempt": "2026-11-30T02:30:00Z", "error": "Permission denied (publickey)."}
	body := b.do("GET", "/status", nil, "").Body.String()
	if !strings.Contains(body, "<strong>The last backup failed</strong>") || !strings.Contains(body, "Permission denied (publickey).") {
		t.Errorf("no warning:\n%s", body)
	}
	f.overBackup = map[string]any{"attempt": "2026-11-30T02:30:00Z", "success": "2026-11-30T02:30:00Z"}
	if body := b.do("GET", "/status", nil, "").Body.String(); strings.Contains(body, "The last backup failed") {
		t.Error("a backup that worked is warned of")
	}
}

func TestOverviewFilter(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	body := b.do("GET", "/status", nil, "").Body.String() + b.do("GET", "/status?tab=interfaces", nil, "").Body.String()
	for _, want := range []string{`<input id="q" name="q" type="search" value="" data-filter`, `<tr data-find="`, "site-b", "enX1"} {
		if !strings.Contains(body, want) {
			t.Errorf("the Overview lacks %q", want)
		}
	}
	// Without the script the gateway narrows the page: every word must be in the line.
	body = b.do("GET", "/status?q=SITE-B+up", nil, "").Body.String()
	if !strings.Contains(body, "<strong>site-b</strong>") || !strings.Contains(body, `value="SITE-B up"`) || !strings.Contains(body, `href="/status">Show all</a>`) || strings.Contains(body, "<code>enX1</code>") {
		t.Error("the Overview is not narrowed to what was asked for")
	}
	if body := b.do("GET", "/status?q=no-such-thing", nil, "").Body.String(); !strings.Contains(body, "No VPN Connection matches") || strings.Contains(body, "<strong>site-b</strong>") {
		t.Error("a query that matches nothing shows lines")
	}
	if js := b.do("GET", "/static/form.js", nil, "").Body.String(); !strings.Contains(js, "data-filter") || !strings.Contains(js, "data-find") {
		t.Error("the script does not narrow the Overview")
	}
}

// Before a commit the Changes page says what the other cluster member
// will not take (D205), and the Cluster tab says "sending" while a change
// is on its way, not "the same".
func TestCommitWarningsAndSending(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	b.in()
	api.pending, api.warnings = true, []string{"gw2 has no interface for IN-0005. It will not take this commit until each of these labels is given to an interface there."}
	if body := b.do("GET", "/changes", nil, "").Body.String(); !strings.Contains(body, `<p class="note warn" role="alert">gw2 has no interface for IN-0005.`) {
		t.Error("the Changes page does not warn")
	}
	me := map[string]any{"uuid": "u1", "name": "gw1", "addresses": []string{"10.0.0.1"}}
	peer := map[string]any{"uuid": "u2", "name": "gw2", "addresses": []string{"10.0.0.2"}}
	api.cluster = map[string]any{"mode": "clustered", "me": me, "peer": peer, "peer_ok": true, "peer_seen": time.Now().Unix(), "peer_release": "0.37.0",
		"revision": 13, "peer_revision": 12, "sync_action": "push", "sync_result": "applied on gw2",
		"accounts_known": true, "accounts_revision": 5, "peer_accounts_revision": 5, "accounts_action": "none"}
	body := b.do("GET", "/cluster", nil, "").Body.String()
	if strings.Count(body, `<span class="state connecting">sending</span>`) != 1 || strings.Count(body, `title="the same on both"`) < 2 {
		t.Errorf("a change on its way is not shown as sending: %d sending", strings.Count(body, "sending</span>"))
	}
}

// The lists have the filter box of the Overview (D206).
func TestListFilters(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	// The fixture of this test has no VPN Connection: the box is there all the same.
	if body := b.do("GET", "/vpn", nil, "").Body.String(); !strings.Contains(body, `action="/vpn" role="search"`) {
		t.Error("/vpn has no filter box")
	}
	for path, hit := range map[string]string{"/interfaces/tunnel": "TUN-0001", "/interfaces": "enX1", "/routing": "VR-01"} {
		body := b.do("GET", path, nil, "").Body.String()
		if !strings.Contains(body, `action="`+path+`" role="search"`) || !strings.Contains(body, `<tr data-find="`) || !strings.Contains(body, hit) {
			t.Errorf("%s has no filter box, or its lines cannot be found", path)
		}
		if body := b.do("GET", path+"?q=no-such-thing", nil, "").Body.String(); !strings.Contains(body, "matches") || strings.Contains(body, `<tr data-find="`) {
			t.Errorf("%s: a query that matches nothing shows lines", path)
		}
		if body := b.do("GET", path+"?q="+strings.ToLower(hit), nil, "").Body.String(); !strings.Contains(body, `<tr data-find="`) {
			t.Errorf("%s: %q is not found", path, hit)
		}
	}
}

func TestHeadingsOfBoxesHaveAPicture(t *testing.T) {
	got := string(withLegendIcons([]byte(`<fieldset><legend>Session Timers</legend></fieldset><legend>Inbound</legend><legend>Proxy IDs: what the tunnel carries</legend><legend>Something Else &amp; More</legend><legend class="x">kept</legend>`)))
	for _, want := range []string{`<legend><svg class="icon" aria-hidden="true"><use href="#i-clock"/></svg>Session Timers</legend>`, `<use href="#i-in"/></svg>Inbound</legend>`, `<use href="#i-routers"/></svg>Proxy IDs`,
		`<use href="#i-sliders"/></svg>Something Else &amp; More</legend>`, `<legend class="x">kept</legend>`} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q in %s", want, got)
		}
	}
	// Every picture named is one the pages carry.
	sprite, _ := assets.ReadFile("assets/icons.html")
	for _, l := range append(legendIcons, struct{ word, icon string }{"", "sliders"}) {
		if !strings.Contains(string(sprite), `id="i-`+l.icon+`"`) {
			t.Errorf("there is no picture %q (for %q)", l.icon, l.word)
		}
	}
}

func TestOSPFStatusPages(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	has := func(what, body string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", what, want)
			}
		}
	}
	has("the OSPF page", b.do("GET", "/routing/ospf?vr=VR-01", nil, "").Body.String(), `<a href="/routing/ospf/status?vr=VR-01">Status</a>`)
	if w := b.do("GET", "/routing/ospf/status?vr=VR-01", nil, ""); w.Code != http.StatusOK {
		t.Fatalf("the status page: %d %s %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	has("the neighbors", b.do("GET", "/routing/ospf/status?vr=VR-01", nil, "").Body.String(), "<h1>OSPF status of VR-01</h1>", `<span class="state up">running</span>`,
		"OSPFv2 router ID 10.201.20.1 · 1 of 2 neighbors full", `<strong><code>10.203.10.1</code></strong><div class="muted small">169.254.1.2</div>`, "<td>OSPFv2</td>",
		`<span class="state up">up</span> <span class="muted small">Full</span>`, `<span class="state connecting">connecting</span> <span class="muted small">ExStart</span>`, `<td class="num">17 s</td>`, "up, 3 × 300 ms",
		"<h2>Areas</h2>", "<td>backbone</td>", "last SPF run 02:19:19 ago · AS boundary router · 3 external LSAs",
		`Interfaces <span class="count">2</span>`, `Routes <span class="count">2</span>`, `Database <span class="count">2</span>`, ">Refresh</a>")
	has("the interfaces", b.do("GET", "/routing/ospf/status?vr=VR-01&tab=interfaces", nil, "").Body.String(), "<code>169.254.1.1/30</code>", "<td>Point-To-Point</td><td>point-to-point</td>",
		`<span class="chip plain">passive</span>`, `<td class="num">5 s</td><td class="num">20 s</td><td class="num">1</td><td class="num">1</td>`)
	has("the routes", b.do("GET", "/routing/ospf/status?vr=VR-01&tab=routes", nil, "").Body.String(), `type="search" data-filter`, `data-find="ospfv2 10.203.10.0/24 external type 2  169.254.1.2 tun-0001"`,
		"<td>external type 2</td><td class=\"num\">20</td>", `<span class="muted">directly connected</span>`)
	has("the database", b.do("GET", "/routing/ospf/status?vr=VR-01&tab=database", nil, "").Body.String(), "<td>Router</td><td><code>10.201.20.1</code></td>", "<td>AS</td><td>OSPFv2</td><td>AS External</td>",
		`<td class="num">1456 s</td><td><code>8000000b</code></td><td>3 links</td>`, "10.203.10.0/24 E2")
}

// Every tick box that stands by itself is drawn as two buttons by the
// page's script (D235), and the rows that only said "Enabled" name what
// the buttons set.
func TestTickBoxesAreSegmentedControls(t *testing.T) {
	b, _, _ := newBrowser(t, true)
	b.in()
	js := b.do("GET", "/static/form.js", nil, "").Body.String()
	for _, want := range []string{"function toggles(root)", `"Enabled"`, `"Disabled"`, `data-seg-yes`, `.checks, .radios, table, .themes`} {
		if !strings.Contains(js, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	if css := b.do("GET", "/static/style.css", nil, "").Body.String(); !strings.Contains(css, "input[type=checkbox].seg-src { display: none") {
		t.Error("the tick box under the buttons is still drawn")
	}
	for _, path := range []string{"/routing/bgp?vr=VR-01", "/routing/bgp?vr=VR-01&tab=settings", "/routing/ospf?vr=VR-01", "/routing/ospf?vr=VR-01&tab=settings", "/routing/bgp/neighbor?vr=VR-01&index=0", "/vpn/edit"} {
		body := b.do("GET", path, nil, "").Body.String()
		if !strings.Contains(body, "Administrative State") || strings.Contains(body, "<strong>Enabled</strong>") {
			t.Errorf("%s does not name the row Administrative State", path)
		}
	}
}

func TestGatewayBundlePage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/system/bundle", nil, "").Body.String()
	for _, want := range []string{`<a href="/system/bundle" aria-current="page">Gateway Bundle</a>`, "<h1>Maintenance</h1>", `value="export">Export Bundle</button>`, `enctype="multipart/form-data"`, `name="file" type="file"`,
		`value="show">Inspect</button>`, `value="import">Import</button>`, `name="sure" value="1" data-seg-yes`, `name="password" type="password"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// Export: the two passphrases must agree; then the browser gets a file.
	api.gone = ""
	v := url.Values{"csrf": {csrf}, "action": {"export"}, "passphrase": {"a long passphrase"}, "passphrase2": {"another"}, "password": {"right"}}
	if body = b.do("POST", "/system/bundle", v, own).Body.String(); !strings.Contains(body, "The two passphrases are not the same.") || api.gone != "" {
		t.Errorf("passphrases that differ: sent %q", api.gone)
	}
	v.Set("passphrase2", "a long passphrase")
	w := b.do("POST", "/system/bundle", v, own)
	if w.Code != 200 || w.Body.String() != "sealed bytes" || w.Header().Get("Content-Type") != "application/octet-stream" || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.HasPrefix(w.Header().Get("Content-Disposition"), `attachment; filename="gw-1-x-`) || !strings.HasSuffix(w.Header().Get("Content-Disposition"), `.bundle"`) {
		t.Errorf("export: %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	// A wrong password of the account is said, and nothing of what was typed comes back.
	v.Set("password", "wrong")
	if body = b.do("POST", "/system/bundle", v, own).Body.String(); !strings.Contains(body, "The action was not done: the password of your account is not correct.") || strings.Contains(body, "a long passphrase") {
		t.Error("a wrong password")
	}
	// A bundle that is uploaded: shown, or imported.
	upload := func(action, password string, sure bool, file string) string {
		var buf bytes.Buffer
		m := multipart.NewWriter(&buf)
		_ = m.WriteField("csrf", csrf)
		_ = m.WriteField("action", action)
		_ = m.WriteField("passphrase", "the passphrase")
		_ = m.WriteField("password", password)
		if sure {
			_ = m.WriteField("sure", "1")
		}
		if file != "" {
			f, _ := m.CreateFormFile("file", "gw.bundle")
			_, _ = f.Write([]byte(file))
		}
		m.Close()
		r := httptest.NewRequest("POST", "https://gw.example/system/bundle", &buf)
		r.RemoteAddr = "192.0.2.50:40000"
		r.Header.Set("Content-Type", m.FormDataContentType())
		r.Header.Set("Origin", own)
		r.AddCookie(&http.Cookie{Name: cookieName, Value: b.cookie})
		rec := httptest.NewRecorder()
		b.h.ServeHTTP(rec, r)
		return rec.Body.String()
	}
	body = upload("show", "right", false, "sealed bytes")
	if !strings.Contains(body, "It is a bundle of this gateway.") || !strings.Contains(body, "No change was made.") || api.gone != `POST /api/v1/bundle/show password=right passphrase=the passphrase data="sealed bytes"` {
		t.Errorf("show: sent %q", api.gone)
	}
	api.gone = ""
	if body = upload("show", "right", false, ""); !strings.Contains(body, "Select the bundle file first. The maximum size is 8 MB.") || api.gone != "" {
		t.Error("a show without a file")
	}
	if body = upload("import", "right", false, "sealed bytes"); !strings.Contains(body, "To import, set Replace This Gateway with the Bundle to Yes.") || api.gone != "" {
		t.Error("an import that was not confirmed")
	}
	if body = upload("import", "right", true, "sealed bytes"); !strings.Contains(body, "The action was not done: this gateway is a member of a cluster.") || !strings.HasPrefix(api.gone, "POST /api/v1/bundle/import") {
		t.Errorf("a refused import: sent %q", api.gone)
	}
	// Only a superuser sees the forms, and a post of another role sends nothing.
	api.role, api.gone = "admin", ""
	if body = b.do("GET", "/system/bundle", nil, "").Body.String(); !strings.Contains(body, "Only a superuser can export or import a gateway bundle.") || strings.Contains(body, `value="export"`) {
		t.Error("an admin sees the forms")
	}
	v.Set("password", "right")
	if b.do("POST", "/system/bundle", v, own); api.gone != "" {
		t.Errorf("an admin's export was sent: %q", api.gone)
	}
}

func TestConfigurationMismatchPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	// Without a mismatch: no banner, no menu entry, and the page says so.
	body := b.do("GET", "/status", nil, "").Body.String()
	if strings.Contains(body, "Configuration mismatch.") || strings.Contains(body, `href="/system/mismatch"`) {
		t.Error("a mismatch is shown where there is none")
	}
	if body = b.do("GET", "/system/mismatch", nil, "").Body.String(); !strings.Contains(body, "There is no mismatch. The configuration is for this gateway.") || strings.Contains(body, "Take Over") {
		t.Error("the page without a mismatch")
	}
	// With one: a banner on every page, the menu entry, and the page.
	api.mismatch = true
	body = b.do("GET", "/status", nil, "").Body.String()
	for _, want := range []string{"<strong>Configuration mismatch.</strong>", `<a class="button small right" href="/system/mismatch">Resolve</a>`, `Configuration Mismatch</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("a page lacks %q", want)
		}
	}
	body = b.do("GET", "/system/mismatch", nil, "").Body.String()
	for _, want := range []string{"<h1>Configuration Mismatch</h1>", "Select the gateway of the configuration that this machine is.", "<code>new-9</code>", "<td>gw-new</td>", "MAC address",
		"Gateway gw-old</legend>", "<code>old-1</code>", "OUT-0001: 192.0.2.11/24", "VR-01: BGP AS 65001 with 1 neighbors", "site-b from 192.0.2.11 (OUT-0001)",
		`<input type="radio" name="uuid" value="old-1">`, `name="sure" value="1" data-seg-yes`, ">Take Over</button>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	post := func(v url.Values) string {
		v.Set("csrf", csrf)
		return b.do("POST", "/system/mismatch", v, own).Body.String()
	}
	// A choice and a Yes are asked for, in words; then it is done.
	api.gone = ""
	if body = post(url.Values{"sure": {"1"}}); !strings.Contains(body, `role="alert">Select the gateway of the configuration that this machine is.`) || api.gone != "" {
		t.Error("without a choice")
	}
	if body = post(url.Values{"uuid": {"old-1"}}); !strings.Contains(body, "To continue, set Take Over the Chosen Gateway&#39;s Configuration to Yes.") || api.gone != "" {
		t.Error("without a Yes")
	}
	body = post(url.Values{"uuid": {"old-1"}, "sure": {"1"}})
	if api.gone != `POST /api/v1/mismatch {"uuid":"old-1"}` || !strings.Contains(body, "This gateway took over that configuration.") || !strings.Contains(body, "This gateway now has the values that gateway old-1 had before.") {
		t.Errorf("the choice: sent %q", api.gone)
	}
	// Only a superuser chooses.
	api.mismatch, api.role, api.gone = true, "admin", ""
	if body = b.do("GET", "/system/mismatch", nil, "").Body.String(); strings.Contains(body, `name="uuid"`) || !strings.Contains(body, "Only a superuser can select which gateway this machine is.") {
		t.Error("an admin may choose")
	}
	if post(url.Values{"uuid": {"old-1"}, "sure": {"1"}}); api.gone != "" {
		t.Errorf("an admin's choice was sent: %q", api.gone)
	}
}

// The two actions of "vgw rehome" on the Cluster page (SPEC §8.6, D238).
func TestClusterRehomeOnThePage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	me := map[string]any{"uuid": "cf61d42d-0000-4000-8000-000000000001", "name": "gw1", "addresses": []string{"172.30.103.11"}}
	api.cluster = map[string]any{"mode": "clustered", "me": me, "rehome": true, "peer": map[string]any{"uuid": "cf61d42d-0000-4000-8000-000000000002", "name": "gw2", "addresses": []string{"172.30.103.12"}}}
	body := b.do("GET", "/cluster", nil, "").Body.String()
	for _, want := range []string{"The management addresses changed", `name="action" value="rehome">Use This Address</button>`, `value="rehome-open">Accept from the Management Network</button>`,
		"The cluster port is open to all of the management network until this gateway connects to the other member again."} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	post := func(v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", "/cluster", v, own)
	}
	if w := post(url.Values{"action": {"rehome"}, "address": {" 172.30.103.99 "}}); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/cluster?done=rehome" ||
		api.gone != `POST /api/v1/cluster {"action":"rehome","address":"172.30.103.99","fingerprint":"","keep":"","password":""}` {
		t.Errorf("an address: %d, sent %s", w.Code, api.gone)
	}
	// Without an address: the other action, whatever stands in the field.
	if post(url.Values{"action": {"rehome-open"}, "address": {"172.30.103.99"}}); api.gone != `POST /api/v1/cluster {"action":"rehome","address":"","fingerprint":"","keep":"","password":""}` {
		t.Errorf("open: sent %s", api.gone)
	}
	api.gone = ""
	if w := post(url.Values{"action": {"rehome"}}); !strings.Contains(w.Body.String(), "or select Accept from the Management Network.") || api.gone != "" {
		t.Errorf("no address: sent %q", api.gone)
	}
	if w := post(url.Values{"action": {"rehome"}, "address": {"192.0.2.1"}}); !strings.Contains(w.Body.String(), "192.0.2.1 is not a different address in the management network of this gateway") {
		t.Error("a refusal is not shown")
	}
	if body = b.do("GET", "/cluster?done=rehome", nil, "").Body.String(); !strings.Contains(body, "the members find each other again in a few seconds") {
		t.Error("no word after it")
	}
}

func TestSNMPPages(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	has := func(what, body string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("%s lacks %q", what, want)
			}
		}
	}
	body := b.do("GET", "/management/snmp", nil, "").Body.String()
	has("the page", body, `<a href="/management/snmp" aria-current="page">SNMP</a>`, "<h1>Management</h1>", "The gateway uses only SNMP version 3", `<a href="/cluster">Cluster</a>`, `name="enabled" value="1" checked`, `name="contact" type="text" maxlength="120" value="noc@example.com"`,
		`name="managers" value="172.30.10.5"`, `<a href="/management/snmp/user?name=nms"><strong>nms</strong></a>`, "<td>SHA-512</td><td>AES-256</td><td>the NMS</td>", ">Add User</a>")
	if strings.Contains(body, "********") {
		t.Error("the page shows a passphrase's placeholder")
	}
	post := func(path string, v url.Values) *httptest.ResponseRecorder {
		v.Set("csrf", csrf)
		return b.do("POST", path, v, own)
	}
	if w := post("/management/snmp", url.Values{"enabled": {"1"}, "contact": {" noc "}, "location": {"Rack 5"}, "managers": {"172.30.10.5", " 172.30.10.0/24 ", ""}}); w.Code != http.StatusSeeOther ||
		api.gone != `PUT /api/v1/snmp {"contact":"noc","enabled":true,"location":"Rack 5","managers":["172.30.10.5","172.30.10.0/24"]}` {
		t.Errorf("settings: %d, sent %s", w.Code, api.gone)
	}
	// A user is a page; nothing of its passphrases is in it.
	body = b.do("GET", "/management/snmp/user?name=nms", nil, "").Body.String()
	has("the user", body, "<h1>SNMP user nms</h1>", `<option value="sha512" selected>SHA-512</option>`, `<option value="aes256" selected>AES-256</option>`, `name="auth_password" type="password"`, "unchanged. Type a new one to replace it.")
	if strings.Contains(body, "********") {
		t.Error("the user's page shows a placeholder")
	}
	// Passphrases left empty stay as they are; one typed is sent as typed.
	post("/management/snmp/user", url.Values{"action": {"save"}, "name": {"nms"}, "comment": {"c"}, "auth": {"sha256"}, "privacy": {"aes128"}, "privacy_password": {" new priv "}})
	if api.gone != `PUT /api/v1/snmp/users/nms {"name":"nms","comment":"c","auth":"sha256","privacy":"aes128","auth_password":"********","privacy_password":" new priv "}` {
		t.Errorf("a change: sent %s", api.gone)
	}
	// A new user needs both, and a free name.
	api.gone = ""
	for form, want := range map[*url.Values]string{
		{"action": {"save"}, "new": {"1"}, "name": {"x"}, "auth_password": {"authpass-1"}}:                                       "A new user must have an authentication passphrase and a privacy passphrase.",
		{"action": {"save"}, "new": {"1"}, "name": {"nms"}, "auth_password": {"authpass-1"}, "privacy_password": {"privpass-1"}}: "There is an SNMP user of that name already.",
		{"action": {"save"}, "new": {"1"}, "auth_password": {"authpass-1"}, "privacy_password": {"privpass-1"}}:                  "Give the user a name.",
	} {
		w := post("/management/snmp/user", *form)
		if !strings.Contains(w.Body.String(), want) || api.gone != "" || strings.Contains(w.Body.String(), "authpass-1") {
			t.Errorf("no %q, sent %q, or a passphrase came back", want, api.gone)
		}
	}
	post("/management/snmp/user", url.Values{"action": {"save"}, "new": {"1"}, "name": {"backup"}, "auth": {"sha256"}, "privacy": {"aes128"}, "auth_password": {"authpass-1"}, "privacy_password": {"privpass-1"}})
	if !strings.Contains(api.gone, `PUT /api/v1/snmp/users/backup`) || !strings.Contains(api.gone, `"auth_password":"authpass-1"`) {
		t.Errorf("a new user: sent %s", api.gone)
	}
	post("/management/snmp/user", url.Values{"action": {"delete"}, "name": {"nms"}})
	if !strings.HasPrefix(api.gone, "DELETE /api/v1/snmp/users/nms") {
		t.Errorf("delete: sent %s", api.gone)
	}
	// SNMP is a tab of Management, between Routes and Cluster (D245), and no
	// longer an item of the menu.
	body = b.do("GET", "/management/routes", nil, "").Body.String()
	if r, sn, c := strings.Index(body, `href="/management/routes"`), strings.Index(body, `<a href="/management/snmp">SNMP</a>`), strings.Index(body, `<a href="/cluster"`); r < 0 || sn < r || c < sn {
		t.Errorf("the SNMP tab is not between Routes and Cluster: %d %d %d", r, sn, c)
	}
	if strings.Contains(body, `href="/system/snmp"`) {
		t.Error("SNMP is still in the menu")
	}
	// A management interface has the SNMP box, and it can be ticked.
	has("a management interface", b.do("GET", "/management/address/edit?if=Mgmt-02", nil, "").Body.String(), `name="service" value="snmp"`)
}

// The TACACS+ tab shows its settings, keeps a set key unless another is
// typed, sends accounting and the role values, and shows a test's
// attributes and role (D299).
func TestTACACSPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	body := b.do("GET", "/authentication/tacacs", nil, "").Body.String()
	for _, want := range []string{`href="/authentication/tacacs" aria-current="page"`, `name="accounting"`, `value="shell"`, `value="priv-lvl"`,
		`name="value-superuser" type="text" value="15"`, "A key is set", "TACACS+ is not available in FIPS mode"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(body, "saml") || strings.Contains(body, "SAML") {
		t.Error("the page still names SAML")
	}
	form := url.Values{"csrf": {csrf}, "action": {"save"}, "enabled": {"1"}, "servers": {"172.30.10.113", ""}, "secret": {""}, "service": {"shell"},
		"role_attribute": {"priv-lvl"}, "second_factor": {"1"}, "accounting": {"1"}, "value-superuser": {"15"}, "value-operator": {"7; 5"}}
	if w := b.do("POST", "/authentication/tacacs", form, "https://gw.example"); w.Code != http.StatusSeeOther {
		t.Fatalf("save: %d", w.Code)
	}
	for _, want := range []string{`"secret":"********"`, `"accounting":true`, `"servers":["172.30.10.113"]`, `{"value":"5","role":"operator"}`} {
		if !strings.Contains(api.gone, want) {
			t.Errorf("sent %s, without %s", api.gone, want)
		}
	}
	// A random key, shown to be copied with the rest of the form as it was
	// typed, and not saved (D361).
	api.gone = ""
	form.Set("action", "generate")
	form.Set("servers", "172.30.10.99")
	body = b.do("POST", "/authentication/tacacs", form, "https://gw.example").Body.String()
	if m := regexp.MustCompile(`name="secret" type="text"[^>]* value="([A-Za-z0-9_-]{32})"`).FindStringSubmatch(body); m == nil || !strings.Contains(body, "172.30.10.99") || api.gone != "" {
		t.Errorf("no random key, or the form lost, or saved (%q)", api.gone)
	}
	test := url.Values{"csrf": {csrf}, "action": {"test"}, "test_name": {"tina"}, "test_password": {"pw"}}
	body = b.do("POST", "/authentication/tacacs", test, "https://gw.example").Body.String()
	for _, want := range []string{"172.30.10.113:49", "roswell-group=vpn-admins", "superuser"} {
		if !strings.Contains(body, want) {
			t.Errorf("the test's answer lacks %q", want)
		}
	}
}

// A peer's request signed on the Certificate Authorities page (D323): the
// certificate comes back with the CA's, to hand to the peer's admin; a CA
// shown lists what it issued, with Revoke for those who may configure.
func TestSignARequestPage(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/objects/cas", nil, "").Body.String()
	for _, want := range []string{"Sign a certificate request", `name="action" value="sign"`, `<textarea name="pem"`, "<option>site-ca</option>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the CA page lacks %q", want)
		}
	}
	got := b.do("POST", "/objects/cas", url.Values{"csrf": {csrf}, "action": {"sign"}, "ca": {"site-ca"}, "name": {"asa-hq"},
		"pem": {"-----BEGIN CERTIFICATE REQUEST-----"}, "sans": {"asa.example.net\r\n198.51.100.7"}}, own).Body.String()
	sent := strings.Join(api.pkiAsked, "\n")
	if !strings.Contains(sent, `"action":"sign"`) || !strings.Contains(sent, `"ca":"site-ca"`) || !strings.Contains(sent, `"sans":["asa.example.net","198.51.100.7"]`) {
		t.Fatalf("sent %s", sent)
	}
	if !strings.Contains(got, "Signed: asa-hq") || strings.Count(got, "-----BEGIN CERTIFICATE-----") != 2 || !strings.Contains(got, "The CA's certificate") {
		t.Fatalf("%s", got)
	}
	// A CA shown lists what it issued.
	shown := b.do("GET", "/objects/cas?show=site-ca", nil, "").Body.String()
	for _, want := range []string{"Certificates it issued", "asa-hq", "1F", "signed from a request", "this gateway's", `href="/objects/cas?show=site-ca&amp;serial=1F#shown"`, `name="serial" value="1F"`, `value="revoke"`} {
		if !strings.Contains(shown, want) {
			t.Errorf("the shown CA lacks %q", want)
		}
	}
	api.gone = ""
	b.do("GET", "/objects/cas?show=site-ca&serial=1F", nil, "")
	if !strings.Contains(api.gone, `"action":"show"`) || !strings.Contains(api.gone, `"ca":"site-ca"`) || !strings.Contains(api.gone, `"name":"1F"`) {
		t.Errorf("show a signed certificate: sent %s", api.gone)
	}
	done := b.do("POST", "/objects/cas", url.Values{"csrf": {csrf}, "action": {"revoke"}, "ca": {"site-ca"}, "serial": {"1F"}, "sure": {"1"}}, own).Body.String()
	if !strings.Contains(api.gone, `"action":"revoke"`) || !strings.Contains(api.gone, `"name":"1F"`) || !strings.Contains(done, "1F is revoked") {
		t.Errorf("revoke: sent %s", api.gone)
	}
}

// The web interface's certificates (D346): the Management tab offers the
// classical and the ML-DSA certificates each in its own list, warns of a
// CA on ECDSA P-256 above the one chosen, and saves both; the Certificates
// page says which certificate serves the web interface, with the warning.
func TestWebCertificateTab(t *testing.T) {
	b, api, _ := newBrowser(t, true)
	csrf := b.in()
	page := b.do("GET", "/management/web", nil, "").Body.String()
	for _, want := range []string{`<a href="/management/web" aria-current="page">Web Certificate</a>`,
		`>The gateway's own (made at install)</option>`, `<option value="web-p256" selected>web-p256: ECDSA P-256, until 2028-01-01 (see the warning)</option>`,
		`<option value="web-pq">web-pq: ML-DSA-87, until 2028-01-01</option>`, "Warning: Certificate web-p256: the CA CN=Lab P-256 above it has an ECDSA P-256 key",
		"Browsers without ML-DSA get the certificate above."} {
		if !strings.Contains(page, want) {
			t.Errorf("%q not on the page:\n%s", want, page)
		}
	}
	// Each list offers its kind only.
	cl, pq, _ := strings.Cut(page, `name="mldsa"`)
	if strings.Contains(cl, `value="web-pq"`) || strings.Contains(pq, `value="web-p256"`) {
		t.Errorf("a certificate in the other list:\n%s", page)
	}
	w := b.do("POST", "/management/web", url.Values{"csrf": {csrf}, "classical": {""}, "mldsa": {"web-pq"}}, own)
	if w.Code != http.StatusSeeOther || !strings.Contains(api.gone, `PUT /api/v1/web-certificates {"classical":"","mldsa":"web-pq"}`) {
		t.Errorf("%d %s", w.Code, api.gone)
	}
	page = b.do("GET", "/objects/certificates", nil, "").Body.String()
	if !strings.Contains(page, "Serves the web interface of roswell-gw1 (classical)") || !strings.Contains(page, "Warning: the CA CN=Lab P-256 above it has an ECDSA P-256 key.") {
		t.Errorf("certificates page:\n%s", page)
	}
}
