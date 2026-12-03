// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd || dragonfly

package load

import (
	"context"
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

func Avg() (*AvgStat, error) {
	return AvgWithContext(context.Background())
}

func AvgWithContext(_ context.Context) (*AvgStat, error) {
	b, err := unix.SysctlRaw("vm.loadavg")
	if err != nil {
		return nil, err
	}
	load, scale, err := parseLoadavg(b)
	if err != nil {
		return nil, err
	}
	if scale == 0 {
		return nil, errors.New("vm.loadavg: fscale is 0")
	}
	return &AvgStat{
		Load1:  float64(load[0]) / float64(scale),
		Load5:  float64(load[1]) / float64(scale),
		Load15: float64(load[2]) / float64(scale),
	}, nil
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
	buf, layout, err := vmtotal()
	if err != nil {
		return nil, err
	}
	running, blocked, err := parseVmtotal(buf, binary.NativeEndian, layout)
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
