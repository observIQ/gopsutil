// SPDX-License-Identifier: BSD-3-Clause
//go:build darwin

package process

import (
	"context"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func (*Process) NumCtxSwitchesWithContext(_ context.Context) (*NumCtxSwitchesStat, error) {
	return nil, common.ErrNotImplementedError
}

func (*Process) PageFaultsWithContext(_ context.Context) (*PageFaultsStat, error) {
	return nil, common.ErrNotImplementedError
}
