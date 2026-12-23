// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

// Package assetstore keeps the pictures of the login page (D241): files
// named by the SHA-256 of their content. The configuration names a
// picture by that hash, so it is the same on every member of a cluster;
// the file itself is fetched from the other member when it is not here.
package assetstore

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"roswell-vpn-gateway/internal/safefile"
)

// Max bounds one picture.
const Max = 3 << 20

var (
	hashForm = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// kinds are the pictures taken, by what the content is, not by a
	// name: no SVG, which can carry a script.
	kinds = map[string]bool{"image/png": true, "image/jpeg": true, "image/webp": true}
)

// Valid reports whether s is written like the name of a picture.
func Valid(s string) bool { return hashForm.MatchString(s) }

// Hash is the name a picture gets.
func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Check says what is wrong with a picture, in words.
func Check(data []byte) error {
	switch {
	case len(data) == 0:
		return errors.New("there is no picture")
	case len(data) > Max:
		return errors.New("the picture is too large")
	case !kinds[http.DetectContentType(data)]:
		return errors.New("the picture must be a PNG, JPEG or WebP file")
	}
	return nil
}

// Store is a directory of pictures.
type Store struct{ Dir string }

func (s *Store) path(hash string) string { return filepath.Join(s.Dir, hash) }

// Put keeps a picture and returns its name.
func (s *Store) Put(data []byte) (string, error) {
	if err := Check(data); err != nil {
		return "", err
	}
	hash := Hash(data)
	if s.Has(hash) {
		return hash, nil
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return "", err
	}
	return hash, safefile.Write(s.path(hash), data, 0o600)
}

// Take keeps a picture that came under a name: it must be what the name
// says, and a picture.
func (s *Store) Take(hash string, data []byte) error {
	if !Valid(hash) || Hash(data) != hash {
		return errors.New("the picture is not the picture that the gateway asked for")
	}
	_, err := s.Put(data)
	return err
}

// Has reports whether a picture is here.
func (s *Store) Has(hash string) bool {
	if !Valid(hash) {
		return false
	}
	info, err := os.Stat(s.path(hash))
	return err == nil && info.Mode().IsRegular()
}

// Get returns a picture.
func (s *Store) Get(hash string) ([]byte, error) {
	if !Valid(hash) {
		return nil, errors.New("this is not the name of a picture")
	}
	return os.ReadFile(s.path(hash))
}

// Prune removes the pictures that are not in keep and were not touched
// for a while (one just uploaded is not in a configuration yet).
func (s *Store) Prune(keep map[string]bool, older time.Duration) {
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || keep[e.Name()] || time.Since(info.ModTime()) < older {
			continue
		}
		_ = os.Remove(filepath.Join(s.Dir, e.Name()))
	}
}
