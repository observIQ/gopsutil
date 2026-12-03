// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package net

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/sys/unix"
)

type freebsdPcblist struct {
	sysctl string
	proto  pcbProto
	family uint32 // 0 for every family in the list
}

var (
	freebsdTCP4 = freebsdPcblist{"net.inet.tcp.pcblist", pcbTCP, freebsdAFInet}
	freebsdTCP6 = freebsdPcblist{"net.inet.tcp.pcblist", pcbTCP, freebsdAFInet6}
	freebsdUDP4 = freebsdPcblist{"net.inet.udp.pcblist", pcbUDP, freebsdAFInet}
	freebsdUDP6 = freebsdPcblist{"net.inet.udp.pcblist", pcbUDP, freebsdAFInet6}

	freebsdUnix = []freebsdPcblist{
		{"net.local.stream.pcblist", pcbUnix, 0},
		{"net.local.dgram.pcblist", pcbUnix, 0},
		{"net.local.seqpacket.pcblist", pcbUnix, 0},
	}
)

var freebsdConnectionKinds = map[string][]freebsdPcblist{
	"all":   append([]freebsdPcblist{freebsdTCP4, freebsdTCP6, freebsdUDP4, freebsdUDP6}, freebsdUnix...),
	"tcp":   {freebsdTCP4, freebsdTCP6},
	"tcp4":  {freebsdTCP4},
	"tcp6":  {freebsdTCP6},
	"udp":   {freebsdUDP4, freebsdUDP6},
	"udp4":  {freebsdUDP4},
	"udp6":  {freebsdUDP6},
	"unix":  freebsdUnix,
	"inet":  {freebsdTCP4, freebsdTCP6, freebsdUDP4, freebsdUDP6},
	"inet4": {freebsdTCP4, freebsdUDP4},
	"inet6": {freebsdTCP6, freebsdUDP6},
}

// sysctlRaw reads a sysctl, retrying when it grew between the size query and
// the read.
func sysctlRaw(name string) ([]byte, error) {
	var err error
	for range 5 {
		var b []byte
		b, err = unix.SysctlRaw(name)
		if !errors.Is(err, unix.ENOMEM) {
			return b, err
		}
	}
	return nil, fmt.Errorf("%s: %w", name, err)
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
	return freebsdConnectionsOf(ctx, kind, pid, maxConn, false)
}

func ConnectionsPidMaxWithoutUidsWithContext(ctx context.Context, kind string, pid int32, maxConn int) ([]ConnectionStat, error) {
	return freebsdConnectionsOf(ctx, kind, pid, maxConn, true)
}

// freebsdConnectionsOf reads the kernel's socket lists and joins them with
// kern.file, the way sockstat(1) does, without running any command.
func freebsdConnectionsOf(_ context.Context, kind string, pid int32, maxConn int, skipUids bool) ([]ConnectionStat, error) {
	if kind == "" {
		kind = "all"
	}
	lists, ok := freebsdConnectionKinds[kind]
	if !ok {
		return nil, fmt.Errorf("invalid kind, %s", kind)
	}

	fileBuf, err := sysctlRaw("kern.file")
	if err != nil {
		return nil, err
	}
	files, err := parseFreeBSDSocketFiles(fileBuf, binary.NativeEndian)
	if err != nil {
		return nil, err
	}

	ret := []ConnectionStat{}
	parsed := map[string][]freebsdPcb{}
	for _, l := range lists {
		pcbs, ok := parsed[l.sysctl]
		if !ok {
			buf, err := sysctlRaw(l.sysctl)
			if err != nil {
				return nil, err
			}
			if pcbs, err = parseFreeBSDPcblist(buf, binary.NativeEndian, l.proto); err != nil {
				return nil, fmt.Errorf("%s: %w", l.sysctl, err)
			}
			parsed[l.sysctl] = pcbs
		}
		if l.family != 0 {
			var picked []freebsdPcb
			for i := range pcbs {
				if pcbs[i].family == l.family {
					picked = append(picked, pcbs[i])
				}
			}
			pcbs = picked
		}
		left := 0
		if maxConn > 0 {
			left = maxConn - len(ret)
		}
		ret = append(ret, freebsdConnections(pcbs, files, pid, left, skipUids)...)
		if maxConn > 0 && len(ret) >= maxConn {
			break
		}
	}
	return ret, nil
}
