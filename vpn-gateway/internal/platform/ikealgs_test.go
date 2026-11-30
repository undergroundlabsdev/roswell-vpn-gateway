// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package platform

import "testing"

func TestParseAlgorithms(t *testing.T) {
	have := parseAlgorithms("encryption:\n  AES_CBC[openssl]\n  AES_GCM_16[openssl]\nke:\n  ECP_384[openssl]\n")
	if len(have) != 3 || !have["AES_CBC"] || !have["ECP_384"] || have["ML_KEM_1024"] || have["ke:"] {
		t.Fatalf("%v", have)
	}
}
