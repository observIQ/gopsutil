// SPDX-License-Identifier: BSD-3-Clause
//go:build !aix && !dragonfly && !freebsd && !netbsd && !openbsd && !solaris

package nfs

import (
	"context"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func statsWithContext(context.Context) (*StatsStat, error) {
	return nil, common.ErrNotImplementedError
}
