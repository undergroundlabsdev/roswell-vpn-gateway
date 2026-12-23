// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"io"
	"net/http"
	"regexp"
	"strconv"
)

// The gateway bundle in the web interface (D236, SPEC §8.10): System,
// Gateway Bundle. Export hands the bundle to the browser as a file; a
// bundle that is uploaded is shown, or imported.

const maxBundleUpload = 8 << 20

type bundlePage struct {
	// Report is what the gateway said about a bundle; Imported that this
	// machine is now its gateway.
	Report   []string
	Imported bool
}

type bundleAnswer struct {
	apiError
	Report   []string `json:"report"`
	Problems []string `json:"problems"`
	Data     []byte   `json:"data"`
	Hostname string   `json:"hostname"`
}

func (s *Server) bundleGet(w http.ResponseWriter, r *http.Request) {
	_, p, ok := s.authed(w, r, "Gateway Bundle", "bundle")
	if !ok {
		return
	}
	p.Bundle = &bundlePage{}
	s.render(w, http.StatusOK, "bundle.html", p)
}

var fileWord = regexp.MustCompile(`[^A-Za-z0-9.-]+`)

func (s *Server) bundlePost(w http.ResponseWriter, r *http.Request) {
	// A bundle comes with the form; nothing larger than one is read.
	r.Body = http.MaxBytesReader(w, r.Body, maxBundleUpload+(64<<10))
	tok, p, ok := s.action(w, r, "Gateway Bundle", "bundle")
	if !ok {
		return
	}
	p.Bundle = &bundlePage{}
	again := func(msg string) {
		p.Error = msg
		s.render(w, http.StatusOK, "bundle.html", p)
	}
	if p.Role != "superuser" {
		again("Only a superuser can export or import a gateway bundle.")
		return
	}
	// Nothing typed here is kept or shown again.
	password, pass := r.PostFormValue("password"), r.PostFormValue("passphrase")
	what := r.PostFormValue("action")
	body := map[string]any{"password": password, "passphrase": pass}
	switch what {
	case "export":
		if pass != r.PostFormValue("passphrase2") {
			again("The two passphrases are not the same.")
			return
		}
	case "show", "import":
		if what == "import" && r.PostFormValue("sure") == "" {
			again("To import, set Replace This Gateway with the Bundle to Yes.")
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			again("Select the bundle file first. The maximum size is 8 MB.")
			return
		}
		data, err := io.ReadAll(io.LimitReader(file, maxBundleUpload+1))
		file.Close()
		if err != nil || len(data) > maxBundleUpload {
			again("The file could not be read, or it is larger than 8 MB.")
			return
		}
		body["data"] = data
	default:
		http.Error(w, "The action is not known.", http.StatusBadRequest)
		return
	}
	if password == "" || pass == "" {
		again("Type the password of your account and the passphrase of the bundle.")
		return
	}
	var ans bundleAnswer
	status, err := s.API.Do("POST", "/api/v1/bundle/"+what, tok, body, &ans)
	switch {
	case err != nil:
		again("The gateway did not answer.")
		return
	case status != http.StatusOK:
		p.Bundle.Report, p.Problems = ans.Report, ans.Problems
		msg := ans.Message
		if msg == "" {
			msg = "the gateway refused the request"
		}
		again("The action was not done: " + msg + ".")
		return
	}
	if what == "export" && len(ans.Data) == 0 {
		again("The gateway did not give a bundle.")
		return
	}
	if what == "export" {
		name := fileWord.ReplaceAllString(ans.Hostname, "-")
		if name == "" || name == "-" {
			name = "gateway"
		}
		name += "-" + s.Now().UTC().Format("2006-01-02") + ".bundle"
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Length", strconv.Itoa(len(ans.Data)))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(ans.Data)
		return
	}
	p.Bundle.Report, p.Bundle.Imported = ans.Report, what == "import"
	if what == "show" {
		p.Notice = "This passphrase opens the bundle. No change was made."
	}
	s.render(w, http.StatusOK, "bundle.html", p)
}
