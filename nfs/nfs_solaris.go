// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package nfs

import (
	"context"
	"errors"
	"os/exec"
)

func statsWithContext(ctx context.Context) (*StatsStat, error) {
	out, err := invoke.CommandWithContext(ctx, "kstat", append([]string{"-p"}, kstatPatterns...)...)
	if err != nil {
		// kstat exits with 1 and prints nothing when no kstat matches.
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 1 && len(out) == 0 && ctx.Err() == nil {
			return nil, ErrNotAvailable
		}
		return nil, err
	}
	return availableStats(parseKstat(string(out)))
}
