// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// Which candidate a change was made from (D363). Every form carries the
// revision of the candidate that its page was made from, beside the form's
// token, and what it changes is asked of the API server with it: when
// somebody else changed the candidate since, nothing is saved and the page
// says so. The admin's own changes, in another window too, are no reason,
// but for the configuration as text, which would undo them.
//
// Who was told may save again: the change is then made with the revision
// they were told of.

// withSeen is the session's token as the handlers hand it to API.Do, with
// the revision of the candidate on the page; SplitToken takes it apart for
// who sends the request.
func withSeen(token string, seen int) string {
	if seen <= 0 {
		return token
	}
	return token + " " + strconv.Itoa(seen)
}

// SplitToken returns the session's token and the revision of the candidate
// to ask with, 0 for none.
func SplitToken(t string) (token string, seen int) {
	token, s, _ := strings.Cut(t, " ")
	seen, _ = strconv.Atoi(s)
	return token, seen
}

// maxTold bounds the sessions in telling; past it all are forgotten, and
// whoever was told is told once more.
const maxTold = 1000

// telling is the API with a memory of what each session was told last.
type telling struct {
	API
	mu   sync.Mutex
	told map[string]int
}

func (t *telling) Do(method, path, token string, body, out any) (int, error) {
	session, seen := SplitToken(token)
	if seen > 0 {
		t.mu.Lock()
		seen = max(seen, t.told[session])
		t.mu.Unlock()
	}
	var raw json.RawMessage
	status, err := t.API.Do(method, path, withSeen(session, seen), body, &raw)
	if err != nil {
		return status, err
	}
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil && status == http.StatusOK {
			return 0, fmt.Errorf("the answer of the API server was not understood: %w", err)
		}
	}
	var was struct {
		Error    string `json:"error"`
		Revision int    `json:"revision"`
	}
	if status == http.StatusConflict && json.Unmarshal(raw, &was) == nil && was.Error == "changed" {
		t.mu.Lock()
		if t.told == nil || len(t.told) >= maxTold {
			t.told = map[string]int{}
		}
		t.told[session] = was.Revision
		t.mu.Unlock()
	}
	return status, nil
}

// formsSeen puts the revision of the candidate into every form of a page,
// beside its token.
func formsSeen(page []byte, csrf string, seen int) []byte {
	if csrf == "" || seen <= 0 {
		return page
	}
	token := []byte(`<input type="hidden" name="csrf" value="` + csrf + `">`)
	return bytes.ReplaceAll(page, token, append(token[:len(token):len(token)], fmt.Sprintf(`<input type="hidden" name="seen" value="%d">`, seen)...))
}

// seenOf is the revision a form came with.
func seenOf(r *http.Request) int {
	n, err := strconv.Atoi(r.PostFormValue("seen"))
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// Changed reports whether a line differs, on the Changes page.
func (p page) Changed() bool {
	for _, l := range p.Diff {
		if l.Class == "add" || l.Class == "del" {
			return true
		}
	}
	return false
}
