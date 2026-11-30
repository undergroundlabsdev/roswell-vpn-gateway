// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 alienbaby <undergroundlabsdev at protonmail dot com>

package confirm

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"roswell-vpn-gateway/internal/localstate"
	"roswell-vpn-gateway/internal/platform"
)

// Undo takes an unconfirmed conversion back: the product no longer starts
// at boot, the machine is no longer recorded as converted, and it reboots.
// Swap areas the product encrypted are given back as they were.
// Nothing the product placed in the kernel survives the reboot, and no
// network configuration file was ever written (D14), so the machine comes
// up with the network configuration it had before.
//
// The reboot is requested even when an earlier step fails: an unreachable
// machine left half converted is the worst outcome.
func Undo(ctx context.Context, sys platform.System, swap platform.Swap, dir string) error {
	var errs []error
	// Swap first: the record of what was taken over is in the state file
	// that is removed below.
	if st, err := localstate.Load(dir); err == nil {
		for _, r := range st.Swap {
			if err := swap.RestoreSwap(ctx, r); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if err := sys.NoStartAtBoot(ctx); err != nil {
		errs = append(errs, err)
	}
	for _, f := range []string{localstate.FileName, FileName} {
		if err := os.Remove(filepath.Join(dir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	if err := sys.Reboot(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
