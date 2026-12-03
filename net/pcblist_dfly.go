// SPDX-License-Identifier: BSD-3-Clause

package net

import (
	"encoding/binary"
	"fmt"
	"net"
)

// DragonFly's socket export structs embed the kernel's struct inpcb, tcpcb
// and unpcb (DragonFly 6.4 amd64, its only arch). A pcblist sysctl is a
// plain array of records that each start with their size_t length; unlike
// FreeBSD it has no xinpgen header or trailer. AF_* and SOCK_* values are
// the same as FreeBSD's.
const (
	sizeOfDflyXinpcb  = 472  // struct xinpcb
	sizeOfDflyXtcpcb  = 1096 // struct xtcpcb
	sizeOfDflyXunpcb  = 912  // struct xunpcb
	sizeOfDflyKinfoFd = 72   // struct kinfo_file

	dflyXiInp     = 8   // xi_inp, struct inpcb
	dflyXiSocket  = 296 // xi_socket, struct xsocket
	dflyXtInp     = 8   // xt_inp
	dflyXtState   = 296 + 104
	dflyXtSocket  = 920
	dflyXuAddr    = 224 // xu_addr, struct sockaddr_un
	dflyXuCaddr   = 480
	dflyXuSocket  = 736
	dflyInpFport  = 44
	dflyInpLport  = 46
	dflyInpFaddr  = 48 // in6 address; an IPv4 address is its last 4 bytes
	dflyInpLaddr  = 64
	dflyInpAF     = 160 // inp_af, AF_INET or AF_INET6
	dflyXsoSo     = 8
	dflyXsoType   = 16
	dflyXsoUID    = 160
	dflyKfPid     = 8
	dflyKfFd      = 16
	dflyKfType    = 32
	dflyKfData    = 56
	dflyDtypeSock = 2
)

// parseDragonFlyPcblist decodes net.inet.tcp.pcblist, net.inet.udp.pcblist
// or a net.local.*.pcblist, the lists netstat(1) reads.
func parseDragonFlyPcblist(buf []byte, order binary.ByteOrder, proto pcbProto) ([]bsdPcb, error) {
	recSize := sizeOfDflyXtcpcb
	switch proto {
	case pcbUDP:
		recSize = sizeOfDflyXinpcb
	case pcbUnix:
		recSize = sizeOfDflyXunpcb
	}
	var ret []bsdPcb
	for off := 0; off < len(buf); off += recSize {
		if len(buf)-off < recSize {
			return nil, fmt.Errorf("pcblist: %d bytes left at offset %d, want %d", len(buf)-off, off, recSize)
		}
		rec := buf[off : off+recSize]
		if n := order.Uint64(rec); n != uint64(recSize) {
			return nil, fmt.Errorf("pcblist: record of %d bytes at offset %d, want %d", n, off, recSize)
		}
		ret = append(ret, decodeDragonFlyPcb(rec, order, proto))
	}
	return ret, nil
}

func decodeDragonFlyPcb(rec []byte, order binary.ByteOrder, proto pcbProto) bsdPcb {
	if proto == pcbUnix {
		xso := rec[dflyXuSocket:]
		return bsdPcb{
			so:       order.Uint64(xso[dflyXsoSo:]),
			family:   freebsdAFUnix,
			sockType: uint32(order.Uint16(xso[dflyXsoType:])),
			laddr:    Addr{IP: sockaddrUnPath(rec[dflyXuAddr:dflyXuCaddr])},
			raddr:    Addr{IP: sockaddrUnPath(rec[dflyXuCaddr:dflyXuSocket])},
			status:   "NONE",
			uid:      order.Uint32(xso[dflyXsoUID:]),
		}
	}

	inp, xso := rec[dflyXiInp:], rec[dflyXiSocket:]
	status := "NONE"
	sockType := uint32(freebsdSockDgram)
	if proto == pcbTCP {
		inp, xso = rec[dflyXtInp:], rec[dflyXtSocket:]
		status = dragonflyTCPStatus(int32(order.Uint32(rec[dflyXtState:])))
		sockType = freebsdSockStream
	}
	p := bsdPcb{
		so:       order.Uint64(xso[dflyXsoSo:]),
		sockType: sockType,
		status:   status,
		uid:      order.Uint32(xso[dflyXsoUID:]),
	}
	// Ports are in network byte order on every arch.
	lport := uint32(binary.BigEndian.Uint16(inp[dflyInpLport:]))
	fport := uint32(binary.BigEndian.Uint16(inp[dflyInpFport:]))
	if inp[dflyInpAF] == freebsdAFInet6 {
		p.family = freebsdAFInet6
		p.laddr = Addr{IP: inet6String(inp[dflyInpLaddr : dflyInpLaddr+16]), Port: lport}
		p.raddr = Addr{IP: inet6String(inp[dflyInpFaddr : dflyInpFaddr+16]), Port: fport}
	} else {
		p.family = freebsdAFInet
		p.laddr = Addr{IP: net.IP(inp[dflyInpLaddr+12 : dflyInpLaddr+16]).String(), Port: lport}
		p.raddr = Addr{IP: net.IP(inp[dflyInpFaddr+12 : dflyInpFaddr+16]).String(), Port: fport}
	}
	return p
}

// parseDragonFlySocketFiles decodes kern.file, an array of struct
// kinfo_file, and returns the descriptors that refer to each socket, keyed by
// the socket's kernel address.
func parseDragonFlySocketFiles(buf []byte, order binary.ByteOrder) (map[uint64][]bsdFileRef, error) {
	if len(buf)%sizeOfDflyKinfoFd != 0 {
		return nil, fmt.Errorf("kern.file: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfDflyKinfoFd)
	}
	ret := map[uint64][]bsdFileRef{}
	for off := 0; off < len(buf); off += sizeOfDflyKinfoFd {
		rec := buf[off : off+sizeOfDflyKinfoFd]
		if n := order.Uint64(rec); n != sizeOfDflyKinfoFd {
			return nil, fmt.Errorf("kern.file: record of %d bytes at offset %d", n, off)
		}
		if int16(order.Uint16(rec[dflyKfType:])) != dflyDtypeSock {
			continue
		}
		fd := int32(order.Uint32(rec[dflyKfFd:]))
		if fd < 0 {
			continue
		}
		so := order.Uint64(rec[dflyKfData:])
		ret[so] = append(ret[so], bsdFileRef{pid: int32(order.Uint32(rec[dflyKfPid:])), fd: uint32(fd)})
	}
	return ret, nil
}

// dragonflyTCPStatus names a DragonFly TCP state. DragonFly's tcp_fsm.h adds
// TCPS_TERMINATING as 0 and numbers the rest one higher than FreeBSD.
func dragonflyTCPStatus(state int32) string {
	return bsdTCPStatus(max(state-1, 0))
}
