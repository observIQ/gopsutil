// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd

package net

import (
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// iflistCounters reads per-interface counters from the NET_RT_IFLIST routing
// sysctl (CTL_NET, PF_ROUTE, 0, AF_UNSPEC, NET_RT_IFLIST, 0), the data
// netstat -i shows, without running netstat. PF_ROUTE differs by OS: 17 on
// FreeBSD and OpenBSD, 34 on NetBSD, where 17 is the old AF_OROUTE that only
// kernels built with the 5.0 compat code answer.
func iflistCounters(netRtIflist int32, l iflistLayout) ([]IOCountersStat, error) {
	buf, length, err := common.CallSyscall([]int32{unix.CTL_NET, unix.AF_ROUTE, 0, unix.AF_UNSPEC, netRtIflist, 0})
	if err != nil {
		return nil, err
	}
	if length > uint64(len(buf)) {
		return nil, fmt.Errorf("NET_RT_IFLIST: length %d past a %d-byte buffer", length, len(buf))
	}
	return parseIflist(buf[:length], binary.NativeEndian, l)
}
