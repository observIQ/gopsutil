// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package net

import (
	"context"
	"encoding/binary"
	"errors"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// Deprecated: use process.PidsWithContext instead
func PidsWithContext(_ context.Context) ([]int32, error) {
	return nil, common.ErrNotImplementedError
}

// IOCountersWithContext reads interface counters from the NET_RT_IFLIST
// routing sysctl, the data netstat -ibn shows, without running netstat.
func IOCountersWithContext(_ context.Context, pernic bool) ([]IOCountersStat, error) {
	buf, err := sysctlMIB([]int32{unix.CTL_NET, unix.AF_ROUTE, 0, 0, unix.NET_RT_IFLIST, 0})
	if err != nil {
		return nil, err
	}
	ret, err := parseIflist(buf, binary.NativeEndian, dragonflyIflist)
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

// sysctlMIB reads a sysctl by MIB, retrying while the data grows between
// the size query and the read.
func sysctlMIB(mib []int32) ([]byte, error) {
	for range 5 {
		var n uintptr
		if _, _, errno := unix.Syscall6(unix.SYS___SYSCTL,
			uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
			0, uintptr(unsafe.Pointer(&n)), 0, 0); errno != 0 {
			return nil, errno
		}
		if n == 0 {
			return nil, nil
		}
		n += n / 8
		buf := make([]byte, n)
		if _, _, errno := unix.Syscall6(unix.SYS___SYSCTL,
			uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
			uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0); errno != 0 {
			if errors.Is(errno, unix.ENOMEM) {
				continue
			}
			return nil, errno
		}
		return buf[:n], nil
	}
	return nil, unix.ENOMEM
}

// parsePcblist and parseSocketFiles decode the DragonFly socket lists for
// net_xpcb_conn.go.
var (
	parsePcblist     = parseDragonFlyPcblist
	parseSocketFiles = parseDragonFlySocketFiles
)
