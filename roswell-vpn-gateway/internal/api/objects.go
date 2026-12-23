// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/json"
	"net/http"
	"slices"

	"roswell-vpn-gateway/internal/accounts"
	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// Address is an address object as the API carries it.
type Address struct {
	Name    string   `json:"name"`
	Value   string   `json:"value"`
	Comment string   `json:"comment"`
	Tags    []string `json:"tags"`
	// Read only: host | network | name, and the VPN Connections that
	// name the object.
	Kind   string   `json:"kind"`
	UsedBy []string `json:"used_by"`
}

// Tag is a tag as the API carries it.
type Tag struct {
	Name    string `json:"name"`
	Color   string `json:"color"`
	Comment string `json:"comment"`
	// Read only: what carries the tag, in words.
	UsedBy []string `json:"used_by"`
}

// objectsOf returns the address objects and tags of a configuration, each
// with what uses it.
func objectsOf(c *config.Config) ([]Address, []Tag) {
	addrUse, tagUse := map[string][]string{}, map[string][]string{}
	for _, v := range c.VPNConnections {
		seen := map[string]bool{}
		for _, n := range append(append(slices.Clone([]string(v.PeerAddresses)), v.ProxyIDLocal...), v.ProxyIDRemote...) {
			if c.Address(n) != nil && !seen[n] {
				addrUse[n], seen[n] = append(addrUse[n], v.Name), true
			}
		}
		for _, t := range v.Tags {
			tagUse[t] = append(tagUse[t], "VPN Connection "+v.Name)
		}
	}
	for _, in := range c.Interfaces {
		for _, t := range in.Tags {
			tagUse[t] = append(tagUse[t], "Interface "+in.Label)
		}
	}
	for _, x := range c.TunnelInterfaces {
		for _, t := range x.Tags {
			tagUse[t] = append(tagUse[t], "Tunnel Interface "+x.Label())
		}
	}
	for _, x := range c.Loopbacks {
		for _, t := range x.Tags {
			tagUse[t] = append(tagUse[t], "Loopback "+x.Label())
		}
	}
	for _, x := range c.VirtualRouters {
		for _, t := range x.Tags {
			tagUse[t] = append(tagUse[t], "Virtual Router "+x.Name)
		}
	}
	addrs, tags := []Address{}, []Tag{}
	for _, a := range c.Addresses {
		for _, t := range a.Tags {
			tagUse[t] = append(tagUse[t], "Address "+a.Name)
		}
		addrs = append(addrs, Address{Name: a.Name, Value: a.Value, Comment: a.Comment, Tags: list(a.Tags), Kind: a.Kind(), UsedBy: list(addrUse[a.Name])})
	}
	for _, t := range c.Tags {
		tags = append(tags, Tag{Name: t.Name, Color: t.Color, Comment: t.Comment, UsedBy: list(tagUse[t.Name])})
	}
	return addrs, tags
}

// objectsGet returns the address objects and the tags of the candidate.
func (s *Server) objectsGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, pending, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	addrs, tags := objectsOf(c)
	reply(w, http.StatusOK, map[string]any{"addresses": addrs, "tags": tags, "colors": config.TagColors, "pending": pending})
}

// addressPut adds an address object or replaces it.
func (s *Server) addressPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in Address
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	before := c.KeyPeers()
	n := config.Address{Name: in.Name, Value: in.Value, Comment: in.Comment, Tags: in.Tags}
	if old := c.Address(n.Name); old != nil {
		*old = n
	} else {
		c.Addresses = append(c.Addresses, n)
	}
	s.storeMoved(w, r, sess, c, before)
}

// storeMoved is store after a change of an address object: a VPN Connection
// whose peer is at another address for it does not keep its key (D363).
func (s *Server) storeMoved(w http.ResponseWriter, r *http.Request, sess *session, c *config.Config, before map[string]map[string]bool) {
	run, _, ok := s.load(w, sess, "running")
	if !ok {
		return
	}
	c.Lost = c.DropMovedKeys(before, run)
	s.store(w, r, sess, c)
}

// addressDelete removes an address object. One that a VPN Connection still
// names goes all the same; the commit is then refused until the VPN
// Connection names another or holds the address itself.
func (s *Server) addressDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	before := c.KeyPeers()
	name, kept := r.PathValue("name"), c.Addresses[:0]
	for _, a := range c.Addresses {
		if a.Name != name {
			kept = append(kept, a)
		}
	}
	if len(kept) == len(c.Addresses) {
		fail(w, http.StatusNotFound, "not_found", "there is no address with that name")
		return
	}
	c.Addresses = kept
	s.storeMoved(w, r, sess, c, before)
}

// tagPut adds a tag or replaces its colour and comment.
func (s *Server) tagPut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	var in Tag
	if !read(w, r, &in) {
		return
	}
	if in.Name != r.PathValue("name") {
		fail(w, http.StatusBadRequest, "bad_request", "the name in the address and the name in the body are different")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	n := config.Tag{Name: in.Name, Color: in.Color, Comment: in.Comment}
	if old := c.Tag(n.Name); old != nil {
		*old = n
	} else {
		c.Tags = append(c.Tags, n)
	}
	s.store(w, r, sess, c)
}

// tagDelete removes a tag and takes it off everything that carries it. A
// tag changes nothing the gateway does, so nothing else is touched.
func (s *Server) tagDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, canWrite) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	name, kept := r.PathValue("name"), c.Tags[:0]
	for _, t := range c.Tags {
		if t.Name != name {
			kept = append(kept, t)
		}
	}
	if len(kept) == len(c.Tags) {
		fail(w, http.StatusNotFound, "not_found", "there is no tag with that name")
		return
	}
	c.Tags = kept
	without := func(tags []string) []string {
		var out []string
		for _, t := range tags {
			if t != name {
				out = append(out, t)
			}
		}
		return out
	}
	for i := range c.Addresses {
		c.Addresses[i].Tags = without(c.Addresses[i].Tags)
	}
	for i := range c.VPNConnections {
		c.VPNConnections[i].Tags = without(c.VPNConnections[i].Tags)
	}
	for i := range c.Interfaces {
		c.Interfaces[i].Tags = without(c.Interfaces[i].Tags)
	}
	for i := range c.TunnelInterfaces {
		c.TunnelInterfaces[i].Tags = without(c.TunnelInterfaces[i].Tags)
	}
	for i := range c.Loopbacks {
		c.Loopbacks[i].Tags = without(c.Loopbacks[i].Tags)
	}
	for i := range c.VirtualRouters {
		c.VirtualRouters[i].Tags = without(c.VirtualRouters[i].Tags)
	}
	s.store(w, r, sess, c)
}

// clusterGet returns this gateway's part in a cluster and whether the
// other member answers (SPEC §8).
func (s *Server) clusterGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	resp := s.ask(w, control.Request{Op: control.OpCluster, Sub: "status"})
	if resp == nil {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(resp.Text))
}

// clusterPost forms or leaves a cluster: action establish (password),
// join (password, address) or leave; or says which configuration stays
// after both members committed while apart: resolve (keep mine or theirs). Only a superuser may: it changes
// which gateway this one trusts.
func (s *Server) clusterPost(w http.ResponseWriter, r *http.Request, sess *session) {
	if sess.role != accounts.RoleSuperuser {
		fail(w, http.StatusForbidden, "forbidden", "only a superuser can make or leave a cluster")
		return
	}
	var in struct {
		Action      string `json:"action"`
		Password    string `json:"password"`
		Address     string `json:"address"`
		Fingerprint string `json:"fingerprint"`
		Keep        string `json:"keep"`
	}
	if !read(w, r, &in) {
		return
	}
	switch in.Action {
	case "establish", "join", "leave", "resolve", "rehome":
	default:
		fail(w, http.StatusBadRequest, "bad_request", "the action must be establish, join, leave, resolve or rehome")
		return
	}
	text, _ := json.Marshal(map[string]string{"password": in.Password, "address": in.Address, "fingerprint": in.Fingerprint, "keep": in.Keep})
	resp, err := s.Backend(control.Request{Op: control.OpCluster, Sub: in.Action, Text: string(text)})
	switch {
	case err != nil:
		fail(w, http.StatusBadGateway, "backend", "the apply daemon of the gateway does not answer")
	case resp.Error != "":
		// What vgwd refuses here is something the admin can put right.
		fail(w, http.StatusConflict, "refused", resp.Error)
	default:
		reply(w, http.StatusOK, map[string]bool{"ok": true})
	}
}
