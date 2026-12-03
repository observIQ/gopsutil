// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package net

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"

	"golang.org/x/sys/unix"
)

var (
	netbsdTCP4 = "net.inet.tcp.pcblist"
	netbsdTCP6 = "net.inet6.tcp6.pcblist"
	netbsdUDP4 = "net.inet.udp.pcblist"
	netbsdUDP6 = "net.inet6.udp6.pcblist"
	netbsdUnix = []string{"net.local.stream.pcblist", "net.local.dgram.pcblist", "net.local.seqpacket.pcblist"}
)

var netbsdConnectionKinds = map[string][]string{
	"all":   append([]string{netbsdTCP4, netbsdTCP6, netbsdUDP4, netbsdUDP6}, netbsdUnix...),
	"tcp":   {netbsdTCP4, netbsdTCP6},
	"tcp4":  {netbsdTCP4},
	"tcp6":  {netbsdTCP6},
	"udp":   {netbsdUDP4, netbsdUDP6},
	"udp4":  {netbsdUDP4},
	"udp6":  {netbsdUDP6},
	"unix":  netbsdUnix,
	"inet":  {netbsdTCP4, netbsdTCP6, netbsdUDP4, netbsdUDP6},
	"inet4": {netbsdTCP4, netbsdUDP4},
	"inet6": {netbsdTCP6, netbsdUDP6},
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

func ConnectionsPidWithContext(ctx context.Context, kind string, pid int32) ([]ConnectionStat, error) {
	return ConnectionsPidMaxWithContext(ctx, kind, pid, 0)
}

func ConnectionsPidWithoutUidsWithContext(ctx context.Context, kind string, pid int32) ([]ConnectionStat, error) {
	return ConnectionsPidMaxWithoutUidsWithContext(ctx, kind, pid, 0)
}

func ConnectionsPidMaxWithContext(ctx context.Context, kind string, pid int32, maxConn int) ([]ConnectionStat, error) {
	return netbsdConnectionsOf(ctx, kind, pid, maxConn, false)
}

func ConnectionsPidMaxWithoutUidsWithContext(ctx context.Context, kind string, pid int32, maxConn int) ([]ConnectionStat, error) {
	return netbsdConnectionsOf(ctx, kind, pid, maxConn, true)
}

// netbsdConnectionsOf reads the kinfo_pcb lists netstat(1) shows, without
// running it, and joins them with kern.file2 to find the descriptors and
// processes that hold each socket.
func netbsdConnectionsOf(_ context.Context, kind string, pid int32, maxConn int, skipUids bool) ([]ConnectionStat, error) {
	if kind == "" {
		kind = "all"
	}
	lists, ok := netbsdConnectionKinds[kind]
	if !ok {
		return nil, fmt.Errorf("invalid kind, %s", kind)
	}

	// CTL_KERN, KERN_FILE2, KERN_FILE_BYPID, every process, record size, count
	fileBuf, err := sysctlMib([]int32{1, 77, 2, -1, sizeOfNetBSDKinfoFile, math.MaxInt32})
	if err != nil {
		return nil, fmt.Errorf("kern.file2: %w", err)
	}
	files, err := parseNetBSDSocketFiles(fileBuf, binary.NativeEndian)
	if err != nil {
		return nil, err
	}

	ret := []ConnectionStat{}
	for _, name := range lists {
		// PCB_ALL, 0, record size, count
		buf, err := sysctlRetry(func() ([]byte, error) {
			return unix.SysctlRaw(name, 0, 0, sizeOfKinfoPcb, math.MaxInt32)
		})
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		pcbs, err := parseNetBSDPcblist(buf, binary.NativeEndian)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		left := 0
		if maxConn > 0 {
			left = maxConn - len(ret)
		}
		ret = append(ret, bsdConnections(pcbs, files, pid, left, skipUids)...)
		if maxConn > 0 && len(ret) >= maxConn {
			break
		}
	}
	return ret, nil
}
