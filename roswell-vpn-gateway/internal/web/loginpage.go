// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// The login page (D222) carries a notice about authorised use and two
// pictures, a background and a logo. Each has a default of the product
// (the pictures are drawings that come with it); a superuser replaces
// them on System, Login Page.

// brandData is what the pages before the login show.
type brandData struct {
	Notice        string `json:"notice"`
	NoticeDefault bool   `json:"notice_default"`
	Background    string `json:"background"` // a mark of the gateway's own picture; "": the default
	Logo          string `json:"logo"`
	// For the settings page: the candidate names a picture of its own, and
	// whether that differs from what the login page shows now.
	BackgroundOwn, LogoOwn     bool
	BackgroundWaits, LogoWaits bool
}

// BackgroundV and LogoV mark the picture in its address, so that a
// browser asks again when it changes.
func (b brandData) BackgroundV() string { return brandMark(b.Background, "brand-background.svg") }
func (b brandData) LogoV() string       { return brandMark(b.Logo, "brand-logo.svg") }

func brandMark(own, builtin string) string {
	if own != "" {
		return own
	}
	return "d" + assetMark(builtin)
}

// brand asks what the login page shows. Without an answer the defaults
// are shown: the login must not fail for a picture.
func (s *Server) brand() *brandData {
	// Asked for at most every few seconds: the login page is open to
	// anyone, and must not be a way to keep the API busy.
	brandSeen.Lock()
	defer brandSeen.Unlock()
	if now := s.Now(); brandSeen.data != nil && brandSeen.owner == s && now.Sub(brandSeen.at) < 10*time.Second && !now.Before(brandSeen.at) {
		copy := *brandSeen.data
		return &copy
	}
	b := &brandData{NoticeDefault: true}
	if status, err := s.API.Do("GET", "/api/v1/login-page", "", nil, b); err != nil || status != http.StatusOK {
		// No answer: the defaults, and no asking again at once either.
		b = &brandData{NoticeDefault: true}
	}
	brandSeen.data, brandSeen.at, brandSeen.owner = b, s.Now(), s
	copy := *b
	return &copy
}

// forgetBrand makes the next page ask again, after a change.
func forgetBrand() {
	brandSeen.Lock()
	brandSeen.data = nil
	brandSeen.Unlock()
}

var brandSeen struct {
	sync.Mutex
	data  *brandData
	at    time.Time
	owner *Server
}

var brandCache struct {
	sync.Mutex
	mark  map[string]string
	ctype map[string]string
	data  map[string][]byte
}

// brandImage serves the background or the logo of the login page: the
// gateway's own picture, or the drawing that comes with the product.
func (s *Server) brandImage(w http.ResponseWriter, r *http.Request) {
	which := r.PathValue("which")
	builtin := map[string]string{"background": "brand-background.svg", "logo": "brand-logo.svg"}[which]
	if builtin == "" {
		http.NotFound(w, r)
		return
	}
	b := s.brand()
	own := map[string]string{"background": b.Background, "logo": b.Logo}[which]
	mark := brandMark(own, builtin)
	if r.URL.Query().Get("v") == mark {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-cache")
	}
	if own == "" {
		data, err := assets.ReadFile("assets/" + builtin)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		_, _ = w.Write(data)
		return
	}
	brandCache.Lock()
	defer brandCache.Unlock()
	if brandCache.mark == nil {
		brandCache.mark, brandCache.ctype, brandCache.data = map[string]string{}, map[string]string{}, map[string][]byte{}
	}
	if brandCache.mark[which] != own {
		var ans struct{ Type, Data, Mark string }
		status, err := s.API.Do("GET", "/api/v1/login-page/image/"+which, "", nil, &ans)
		data, derr := base64.StdEncoding.DecodeString(ans.Data)
		if err != nil || status != http.StatusOK || derr != nil || !strings.HasPrefix(ans.Type, "image/") || ans.Type == "image/svg+xml" {
			http.NotFound(w, r)
			return
		}
		brandCache.mark[which], brandCache.ctype[which], brandCache.data[which] = own, ans.Type, data
	}
	w.Header().Set("Content-Type", brandCache.ctype[which])
	_, _ = w.Write(brandCache.data[which])
}

// loginPageSettings is System, Login Page.
func (s *Server) loginPageSettings(w http.ResponseWriter, r *http.Request) {
	tok, p, ok := s.authed(w, r, "Login Page", "login-page")
	if !ok {
		return
	}
	switch r.URL.Query().Get("done") {
	case "saved":
		p.Notice = "The change is saved. The login page shows it now."
	case "notice":
		p.Notice = "The change is saved to the candidate configuration. The login page shows it after you commit."
	}
	p.Brand = s.brandEdit(tok)
	s.render(w, http.StatusOK, "loginpage.html", p)
}

func (s *Server) loginPagePost(w http.ResponseWriter, r *http.Request) {
	// A picture comes with the form; nothing larger than one is read.
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	tok, p, ok := s.action(w, r, "Login Page", "login-page")
	if !ok {
		return
	}
	var ans configResult
	var status int
	var err error
	which := r.PostFormValue("which")
	switch r.PostFormValue("action") {
	case "notice-save":
		status, err = s.API.Do("PUT", "/api/v1/login-page/notice", tok, map[string]any{"notice": r.PostFormValue("notice")}, &ans)
	case "notice-default":
		status, err = s.API.Do("PUT", "/api/v1/login-page/notice", tok, map[string]any{"default": true}, &ans)
	case "image-default":
		status, err = s.API.Do("DELETE", "/api/v1/login-page/image/"+which, tok, nil, &ans)
	case "image-upload":
		file, _, ferr := r.FormFile("file")
		if ferr != nil {
			p.Error = "Select a picture file first. The maximum size is 3 MB for the background and 1 MB for the logo."
			break
		}
		data, rerr := io.ReadAll(file)
		file.Close()
		if rerr != nil {
			p.Error = "The picture could not be read."
			break
		}
		status, err = s.API.Do("PUT", "/api/v1/login-page/image/"+which, tok, map[string]string{"data": base64.StdEncoding.EncodeToString(data)}, &ans)
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	switch {
	case p.Error != "":
	case err != nil:
		p.Error = "The gateway did not answer."
	case status != http.StatusOK:
		p.Error = ans.Message
	case len(ans.Problems) > 0:
		p.Problems = ans.Problems
	default:
		forgetBrand()
		// The notice and the pictures are part of the configuration (D239, D241).
		http.Redirect(w, r, "/system/login-page?done=notice", http.StatusSeeOther)
		return
	}
	p.Brand = s.brandEdit(tok)
	s.render(w, http.StatusOK, "loginpage.html", p)
}

// brandEdit is the login page as the settings page edits it: the pictures
// in use, and the notice as the candidate has it (D239).
func (s *Server) brandEdit(tok string) *brandData {
	b := s.brand()
	var n struct {
		Notice        string `json:"notice"`
		NoticeDefault bool   `json:"notice_default"`
		Background    string `json:"background"`
		Logo          string `json:"logo"`
	}
	if status, err := s.API.Do("GET", "/api/v1/login-page/notice", tok, nil, &n); err == nil && status == http.StatusOK {
		b.Notice, b.NoticeDefault = n.Notice, n.NoticeDefault
		// A picture the candidate names and the login page does not show
		// yet waits for a commit.
		b.BackgroundWaits, b.LogoWaits = n.Background != b.Background, n.Logo != b.Logo
		b.BackgroundOwn, b.LogoOwn = n.Background != "", n.Logo != ""
	}
	return b
}
