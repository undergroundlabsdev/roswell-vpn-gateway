// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package api

import (
	"os"
	"testing"
	"time"
)

// here is what a login without an address is counted under.
const here = "?"

func TestMain(m *testing.M) {
	refusalStep = time.Nanosecond // a refused login does not wait in the tests
	os.Exit(m.Run())
}
