// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package assetstore

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	png, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")
	s := &Store{Dir: filepath.Join(t.TempDir(), "assets")}
	hash, err := s.Put(png)
	if err != nil || !Valid(hash) || hash != Hash(png) || !s.Has(hash) {
		t.Fatalf("put: %q %v", hash, err)
	}
	if got, err := s.Get(hash); err != nil || string(got) != string(png) {
		t.Errorf("get: %v", err)
	}
	// What is no picture, too large, or not what its name says is not kept.
	for name, data := range map[string][]byte{"a drawing in SVG": []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>1</script></svg>`), "text": []byte("hello"), "nothing": nil, "too large": make([]byte, Max+1)} {
		if _, err := s.Put(data); err == nil {
			t.Errorf("%s was kept", name)
		}
	}
	if s.Take(Hash([]byte("x")), png) == nil || s.Take("../../etc/passwd", png) == nil {
		t.Error("a picture was taken under a name that is not its own")
	}
	if err := s.Take(hash, png); err != nil {
		t.Errorf("take: %v", err)
	}
	for _, bad := range []string{"", "abc", "../" + hash, hash + "/x"} {
		if s.Has(bad) {
			t.Errorf("%q is here", bad)
		}
		if _, err := s.Get(bad); err == nil {
			t.Errorf("%q was read", bad)
		}
	}
	// Pruning keeps what is named and what is new.
	s.Prune(map[string]bool{}, time.Hour)
	if !s.Has(hash) {
		t.Error("a new picture was pruned")
	}
	old := time.Now().Add(-48 * time.Hour)
	_ = os.Chtimes(filepath.Join(s.Dir, hash), old, old)
	s.Prune(map[string]bool{hash: true}, time.Hour)
	if !s.Has(hash) {
		t.Error("a picture that is named was pruned")
	}
	s.Prune(map[string]bool{}, time.Hour)
	if s.Has(hash) {
		t.Error("an old picture nobody names is still here")
	}
}
