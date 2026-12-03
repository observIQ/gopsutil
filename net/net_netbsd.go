// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package net

import (
	"context"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// Deprecated: use process.PidsWithContext instead
func PidsWithContext(_ context.Context) ([]int32, error) {
	return nil, common.ErrNotImplementedError
}

// IOCountersWithContext reads interface counters from the NET_RT_IFLIST
// routing sysctl, the data netstat -inbd shows, without running netstat.
// struct if_data has no output drop counter on NetBSD, so Dropout comes from
// the send queue, as netstat -d reads it.
func IOCountersWithContext(_ context.Context, pernic bool) ([]IOCountersStat, error) {
	ret, err := iflistCounters(6, netbsdIflist)
	if err != nil {
		return nil, err
	}
	for i := range ret {
		if ret[i].Name == "" {
			continue
		}
		if drops, err := sendQueueDrops(ret[i].Name); err == nil {
			ret[i].Dropout = drops
		}
	}
	if !pernic {
		return getIOCountersAll(ret), nil
	}
	return ret, nil
}

// sendQueueDrops reads net.interfaces.<name>.sndq.drops. Tests replace it.
var sendQueueDrops = func(name string) (uint64, error) {
	return unix.SysctlUint64("net.interfaces." + name + ".sndq.drops")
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
