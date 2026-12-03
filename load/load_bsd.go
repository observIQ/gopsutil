// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd

package load

import (
	"context"
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/unix"
)

func Avg() (*AvgStat, error) {
	return AvgWithContext(context.Background())
}

func AvgWithContext(_ context.Context) (*AvgStat, error) {
	// This SysctlRaw method borrowed from
	// https://github.com/prometheus/node_exporter/blob/master/collector/loadavg_freebsd.go
	type loadavg struct {
		load  [3]uint32
		scale int
	}
	b, err := unix.SysctlRaw("vm.loadavg")
	if err != nil {
		return nil, err
	}
	load := *(*loadavg)(unsafe.Pointer((&b[0])))
	scale := float64(load.scale)
	ret := &AvgStat{
		Load1:  float64(load.load[0]) / scale,
		Load5:  float64(load.load[1]) / scale,
		Load15: float64(load.load[2]) / scale,
	}

	return ret, nil
}

// Misc returns miscellaneous host-wide statistics.
func Misc() (*MiscStat, error) {
	return MiscWithContext(context.Background())
}

// MiscWithContext reports the run queue length and the threads in disk wait
// from struct vmtotal, the r and b columns of vmstat(8), without running ps.
// Like procs_running and procs_blocked on Linux, they count threads, and the
// run queue includes the calling thread.
func MiscWithContext(_ context.Context) (*MiscStat, error) {
	buf, rqOffset, size, err := vmtotal()
	if err != nil {
		return nil, err
	}
	running, blocked, err := parseVmtotal(buf, binary.NativeEndian, rqOffset, size)
	if err != nil {
		return nil, err
	}

	created, err := procsCreated()
	if err != nil {
		return nil, err
	}

	return &MiscStat{
		ProcsRunning: running,
		ProcsBlocked: blocked,
		ProcsCreated: created,
	}, nil
}
