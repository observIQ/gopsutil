// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package net

import (
	"context"
	"encoding/binary"
	"fmt"
	"math"
)

// openbsdKind selects sockets by family and type.
type openbsdKind struct {
	families []uint32
	types    []uint32 // nil for every type
}

var (
	inetTypes   = []uint32{onSockStream, onSockDgram}
	tcpTypes    = []uint32{onSockStream}
	udpTypes    = []uint32{onSockDgram}
	bothInet    = []uint32{onAFInet, onAFInet6}
	openbsdUnix = openbsdKind{families: []uint32{onAFUnix}}
)

var openbsdConnectionKinds = map[string][]openbsdKind{
	"all":   {{bothInet, inetTypes}, openbsdUnix},
	"tcp":   {{bothInet, tcpTypes}},
	"tcp4":  {{[]uint32{onAFInet}, tcpTypes}},
	"tcp6":  {{[]uint32{onAFInet6}, tcpTypes}},
	"udp":   {{bothInet, udpTypes}},
	"udp4":  {{[]uint32{onAFInet}, udpTypes}},
	"udp6":  {{[]uint32{onAFInet6}, udpTypes}},
	"unix":  {openbsdUnix},
	"inet":  {{bothInet, inetTypes}},
	"inet4": {{[]uint32{onAFInet}, inetTypes}},
	"inet6": {{[]uint32{onAFInet6}, inetTypes}},
}

func (k openbsdKind) match(s *openbsdSocket) bool {
	in := func(v uint32, set []uint32) bool {
		for _, x := range set {
			if v == x {
				return true
			}
		}
		return false
	}
	return in(s.family, k.families) && (k.types == nil || in(s.sockType, k.types))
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
	return openbsdConnectionsOf(ctx, kind, pid, maxConn, false)
}

func ConnectionsPidMaxWithoutUidsWithContext(ctx context.Context, kind string, pid int32, maxConn int) ([]ConnectionStat, error) {
	return openbsdConnectionsOf(ctx, kind, pid, maxConn, true)
}

// openbsdConnectionsOf reads the socket records netstat(1) and fstat(1) show,
// without running them: every process's descriptors (KERN_FILE_BYPID) and
// every inet socket (KERN_FILE_BYFILE, DTYPE_SOCKET), which also covers
// sockets no process holds.
func openbsdConnectionsOf(_ context.Context, kind string, pid int32, maxConn int, skipUids bool) ([]ConnectionStat, error) {
	if kind == "" {
		kind = "all"
	}
	kinds, ok := openbsdConnectionKinds[kind]
	if !ok {
		return nil, fmt.Errorf("invalid kind, %s", kind)
	}
	read := func(op, arg int32) ([]openbsdSocket, error) {
		// CTL_KERN, KERN_FILE, op, arg, record size, count
		buf, err := sysctlMib([]int32{1, 73, op, arg, sizeOfOpenBSDKinfoFile, math.MaxInt32})
		if err != nil {
			return nil, fmt.Errorf("kern.file: %w", err)
		}
		all, err := parseOpenBSDSockets(buf, binary.NativeEndian)
		if err != nil {
			return nil, err
		}
		var picked []openbsdSocket
		for i := range all {
			for _, k := range kinds {
				if k.match(&all[i]) {
					picked = append(picked, all[i])
					break
				}
			}
		}
		return picked, nil
	}
	held, err := read(2, -1) // KERN_FILE_BYPID, every process
	if err != nil {
		return nil, err
	}
	var all []openbsdSocket
	if pid == 0 {
		if all, err = read(1, dtypeSocket); err != nil { // KERN_FILE_BYFILE
			return nil, err
		}
	}
	ret := openbsdConnections(held, all, pid, maxConn, skipUids)
	if ret == nil {
		ret = []ConnectionStat{}
	}
	return ret, nil
}
