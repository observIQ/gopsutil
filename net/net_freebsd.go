// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package net

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// Deprecated: use process.PidsWithContext instead
func PidsWithContext(_ context.Context) ([]int32, error) {
	return nil, common.ErrNotImplementedError
}

// IOCountersWithContext reads interface counters from the NET_RT_IFLIST
// routing sysctl, the data netstat -ibdnW shows, without running netstat.
func IOCountersWithContext(_ context.Context, pernic bool) ([]IOCountersStat, error) {
	// CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_IFLIST, 0
	buf, length, err := common.CallSyscall([]int32{4, 17, 0, 0, 3, 0})
	if err != nil {
		return nil, err
	}
	if length > uint64(len(buf)) {
		return nil, fmt.Errorf("NET_RT_IFLIST: length %d past a %d-byte buffer", length, len(buf))
	}
	ret, err := parseFreeBSDIflist(buf[:length], binary.NativeEndian)
	if err != nil {
		return nil, err
	}
	if !pernic {
		return getIOCountersAll(ret), nil
	}
	return ret, nil
}

func IOCountersByFileWithContext(ctx context.Context, pernic bool, _ string) ([]IOCountersStat, error) {
	return IOCountersWithContext(ctx, pernic)
}

func FilterCountersWithContext(_ context.Context) ([]FilterStat, error) {
	return nil, common.ErrNotImplementedError
}

func ConntrackStatsWithContext(_ context.Context, _ bool) ([]ConntrackStat, error) {
	return nil, common.ErrNotImplementedError
}

func ProtoCountersWithContext(_ context.Context, _ []string) ([]ProtoCountersStat, error) {
	return nil, common.ErrNotImplementedError
}
