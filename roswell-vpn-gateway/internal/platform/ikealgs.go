// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import "strings"

// parseAlgorithms reads `swanctl --list-algs`: a heading per kind, and
// below it one indented line per algorithm, "AES_CBC[openssl]".
func parseAlgorithms(text string) map[string]bool {
	have := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, " ") {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSpace(line), "[")
		if name != "" {
			have[name] = true
		}
	}
	return have
}
