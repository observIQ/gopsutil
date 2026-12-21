// SPDX-License-Identifier: BSD-3-Clause
//go:build !linux && !windows && !(freebsd && (amd64 || 386 || arm64 || arm))

package disk

import (
	"context"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// SMARTRawWithContext is SMARTRaw with a context.
func SMARTRawWithContext(_ context.Context, _ ...string) (map[string]SMARTRawStat, error) {
	return map[string]SMARTRawStat{}, common.ErrNotImplementedError
}
