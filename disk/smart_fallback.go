// SPDX-License-Identifier: BSD-3-Clause
//go:build !linux && !windows && !darwin && !(freebsd && (amd64 || 386 || arm64 || arm)) && !(dragonfly && amd64) && !(netbsd && amd64) && !(openbsd && amd64) && !(solaris && amd64) && !aix

package disk

import (
	"context"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// SMARTRawWithContext is SMARTRaw with a context.
func SMARTRawWithContext(_ context.Context, _ ...string) (map[string]SMARTRawStat, error) {
	return map[string]SMARTRawStat{}, common.ErrNotImplementedError
}
