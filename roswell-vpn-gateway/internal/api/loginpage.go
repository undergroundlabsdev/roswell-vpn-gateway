// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	"roswell-vpn-gateway/internal/config"
	"roswell-vpn-gateway/internal/control"
)

// The login page (D222): a notice about authorised use, and two images,
// a background and a logo. Each has a default that comes with the
// product; a superuser can replace them. They are part of the
// configuration (D239, D241): the notice as text, a picture by the name of
// its content, with the file kept by the gateway's daemon and fetched by
// the other member of a cluster.

// DefaultNotice is the notice of a gateway that has none of its own.
const DefaultNotice = "This system is for authorized use only. Activity on it may be monitored and recorded. " +
	"Unauthorized access or use is prohibited and may lead to disciplinary action and to civil or criminal penalties. " +
	"By logging in you confirm that you are authorized and that you accept these terms."

const (
	maxBackground = 3 << 20
	maxLogo       = 1 << 20
)

// imageTypes are the kinds of picture taken, by what the content is, not
// by a name: no SVG, which can carry a script.
var imageTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/webp": true}

func imageLimit(which string) (int, bool) {
	switch which {
	case "background":
		return maxBackground, true
	case "logo":
		return maxLogo, true
	}
	return 0, false
}

// loginPageGet says what the login page shows. It needs no session: the
// login page is shown before one exists.
func (s *Server) loginPageGet(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{"notice": DefaultNotice, "notice_default": true, "background": "", "logo": ""}
	// The notice is part of the configuration in force (D239), the same
	// on every member of a cluster; the pictures are this gateway's own.
	if resp, err := s.Backend(control.Request{Op: control.OpLoginNotice}); err == nil && resp.Error == "" {
		if !resp.Unset {
			out["notice"], out["notice_default"] = resp.Text, false
		}
		// A picture is named by its content (D241); the name is its mark.
		for _, which := range []string{"background", "logo"} {
			out[which] = resp.LoginImages[which]
		}
	}
	reply(w, http.StatusOK, out)
}

// loginImageGet returns a picture of the login page that is in force.
func (s *Server) loginImageGet(w http.ResponseWriter, r *http.Request) {
	which := r.PathValue("which")
	if _, ok := imageLimit(which); !ok {
		fail(w, http.StatusNotFound, "not_found", "there is no picture with this name")
		return
	}
	resp, err := s.Backend(control.Request{Op: control.OpLoginNotice})
	if err != nil || resp.Error != "" || resp.LoginImages[which] == "" {
		fail(w, http.StatusNotFound, "not_found", "the default picture is in use")
		return
	}
	hash := resp.LoginImages[which]
	pic, err := s.Backend(control.Request{Op: control.OpAsset, Sub: "get", Name: hash})
	if err != nil || pic.Error != "" || !imageTypes[http.DetectContentType(pic.Data)] {
		fail(w, http.StatusNotFound, "not_found", "the default picture is in use")
		return
	}
	reply(w, http.StatusOK, map[string]string{"type": http.DetectContentType(pic.Data), "data": base64.StdEncoding.EncodeToString(pic.Data), "mark": hash})
}

// loginNoticePut sets the notice, or goes back to the default one.
func (s *Server) loginNoticePut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	var req struct {
		Notice  string `json:"notice"`
		Default bool   `json:"default"`
	}
	if !read(w, r, &req) {
		return
	}
	text := strings.TrimSpace(strings.ReplaceAll(req.Notice, "\r\n", "\n"))
	if !req.Default && (len(text) > config.MaxLoginNotice || !utf8.ValidString(text) || strings.ContainsRune(text, 0)) {
		fail(w, http.StatusBadRequest, "bad_request", "the notice can have up to 2000 characters of text")
		return
	}
	// Into the candidate: in force, on every member, after a commit (D239).
	// An empty notice is kept as one: the login page then shows none.
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	c.LoginNotice = &text
	if req.Default {
		c.LoginNotice = nil
	}
	s.store(w, r, sess, c)
}

// loginNoticeGet answers with the notice as the candidate has it, for the
// page that edits it.
func (s *Server) loginNoticeGet(w http.ResponseWriter, _ *http.Request, sess *session) {
	if !s.need(w, sess, canRead) {
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	out := map[string]any{"notice": DefaultNotice, "notice_default": true, "background": c.LoginImages["background"], "logo": c.LoginImages["logo"]}
	if c.LoginNotice != nil {
		out["notice"], out["notice_default"] = *c.LoginNotice, false
	}
	reply(w, http.StatusOK, out)
}

// loginImagePut takes a picture: PNG, JPEG or WebP, by its content.
func (s *Server) loginImagePut(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	which := r.PathValue("which")
	limit, ok := imageLimit(which)
	if !ok {
		fail(w, http.StatusNotFound, "not_found", "there is no picture with this name")
		return
	}
	var req struct {
		Data string `json:"data"`
	}
	// Base64 is a third longer than what it holds.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, int64(limit)*4/3+4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the picture is too large, or the gateway did not understand the request")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.Data)
	switch {
	case err != nil || len(data) == 0:
		fail(w, http.StatusBadRequest, "bad_request", "no picture was sent")
		return
	case len(data) > limit:
		fail(w, http.StatusBadRequest, "bad_request", "the picture is too large")
		return
	case !imageTypes[http.DetectContentType(data)]:
		fail(w, http.StatusBadRequest, "bad_request", "the picture must be a PNG, JPEG or WebP file")
		return
	}
	// The picture is kept on this gateway under the name of its content,
	// and the candidate names it: in force, on every member, after a
	// commit (D241). The other member fetches the file by that name.
	kept, err := s.Backend(control.Request{Op: control.OpAsset, Sub: "put", Data: data})
	if err != nil || kept.Error != "" || kept.Text == "" {
		fail(w, http.StatusInternalServerError, "internal", "the picture could not be stored")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	images := map[string]string{}
	for k, v := range c.LoginImages {
		images[k] = v
	}
	images[which] = kept.Text
	c.LoginImages = images
	s.store(w, r, sess, c)
}

// loginImageDelete goes back to the default picture.
func (s *Server) loginImageDelete(w http.ResponseWriter, r *http.Request, sess *session) {
	if !s.need(w, sess, isSuper) {
		return
	}
	which := r.PathValue("which")
	if _, ok := imageLimit(which); !ok {
		fail(w, http.StatusNotFound, "not_found", "there is no picture with this name")
		return
	}
	c, _, ok := s.load(w, sess, "candidate")
	if !ok {
		return
	}
	images := map[string]string{}
	for k, v := range c.LoginImages {
		if k != which {
			images[k] = v
		}
	}
	c.LoginImages = images
	if len(images) == 0 {
		c.LoginImages = nil
	}
	s.store(w, r, sess, c)
}
