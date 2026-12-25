// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package net

import (
	"context"
	"runtime"
	"syscall"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func IOCountersWithContext(ctx context.Context, pernic bool) ([]IOCountersStat, error) {
	ret, err := sunosLinkCounters(ctx, invoke.CommandWithContext, runtime.GOOS != "illumos")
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

// Deprecated: use process.PidsWithContext instead
func PidsWithContext(_ context.Context) ([]int32, error) {
	return nil, common.ErrNotImplementedError
}

func ConnectionsWithContext(ctx context.Context, kind string) ([]ConnectionStat, error) {
	return ConnectionsPidWithContext(ctx, kind, 0)
}

func ConnectionsMaxWithContext(ctx context.Context, kind string, maxConn int) ([]ConnectionStat, error) {
	return ConnectionsPidMaxWithContext(ctx, kind, 0, maxConn)
}

func ConnectionsWithoutUidsWithContext(ctx context.Context, kind string) ([]ConnectionStat, error) {
	return ConnectionsMaxWithoutUidsWithContext(ctx, kind, 0)
}

func ConnectionsMaxWithoutUidsWithContext(ctx context.Context, kind string, maxConn int) ([]ConnectionStat, error) {
	return ConnectionsPidMaxWithoutUidsWithContext(ctx, kind, 0, maxConn)
}

func ConnectionsPidWithoutUidsWithContext(ctx context.Context, kind string, pid int32) ([]ConnectionStat, error) {
	return ConnectionsPidMaxWithoutUidsWithContext(ctx, kind, pid, 0)
}

func ConnectionsPidWithContext(ctx context.Context, kind string, pid int32) ([]ConnectionStat, error) {
	return ConnectionsPidMaxWithContext(ctx, kind, pid, 0)
}

func ConnectionsPidMaxWithContext(ctx context.Context, kind string, pid int32, maxConn int) ([]ConnectionStat, error) {
	return connectionsPidMaxWithoutUidsWithContext(ctx, kind, pid, maxConn, false)
}

func ConnectionsPidMaxWithoutUidsWithContext(ctx context.Context, kind string, pid int32, maxConn int) ([]ConnectionStat, error) {
	return connectionsPidMaxWithoutUidsWithContext(ctx, kind, pid, maxConn, true)
}

// The netstat(8) -f/-P pairs connections are read from.
var (
	sunosTCP4 = sunosConnKind{af: "inet", proto: "tcp", family: syscall.AF_INET, sockType: syscall.SOCK_STREAM}
	sunosTCP6 = sunosConnKind{af: "inet6", proto: "tcp", family: syscall.AF_INET6, sockType: syscall.SOCK_STREAM}
	sunosUDP4 = sunosConnKind{af: "inet", proto: "udp", family: syscall.AF_INET, sockType: syscall.SOCK_DGRAM}
	sunosUDP6 = sunosConnKind{af: "inet6", proto: "udp", family: syscall.AF_INET6, sockType: syscall.SOCK_DGRAM}
)

// sunosConnectionKinds maps each connection kind to the netstat(8) reads it needs. Unix
// domain sockets are not read, so "all" covers the inet kinds only.
var sunosConnectionKinds = map[string][]sunosConnKind{
	"all":   {sunosTCP4, sunosTCP6, sunosUDP4, sunosUDP6},
	"inet":  {sunosTCP4, sunosTCP6, sunosUDP4, sunosUDP6},
	"inet4": {sunosTCP4, sunosUDP4},
	"inet6": {sunosTCP6, sunosUDP6},
	"tcp":   {sunosTCP4, sunosTCP6},
	"tcp4":  {sunosTCP4},
	"tcp6":  {sunosTCP6},
	"udp":   {sunosUDP4, sunosUDP6},
	"udp4":  {sunosUDP4},
	"udp6":  {sunosUDP6},
}

func connectionsPidMaxWithoutUidsWithContext(ctx context.Context, kind string, pid int32, maxConn int, _ bool) ([]ConnectionStat, error) {
	return sunosConnections(ctx, invoke.CommandWithContext, sunosConnectionKinds, kind, pid, maxConn)
}
