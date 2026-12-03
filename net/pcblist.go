// SPDX-License-Identifier: BSD-3-Clause

package net

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
)

// FreeBSD's socket export structs (xinpgen, xinpcb, xtcpcb, xunpcb, xfile)
// use fixed-width fields, so their layout is the same on every arch. The
// offsets below come from offsetof() on FreeBSD 14.5 (amd64) and 15.1 (amd64
// and arm64), which agree.
const (
	freebsdAFUnix  = 1
	freebsdAFInet  = 2
	freebsdAFInet6 = 28

	freebsdSockStream    = 1
	freebsdSockDgram     = 2
	freebsdSockSeqpacket = 5
)

type pcbProto int

const (
	pcbTCP pcbProto = iota
	pcbUDP
	pcbUnix
)

// bsdPcb is one socket from a FreeBSD or NetBSD pcblist sysctl.
type bsdPcb struct {
	so       uint64 // kernel address of the socket, 0 if it has none
	family   uint32
	sockType uint32
	laddr    Addr
	raddr    Addr
	status   string
	uid      uint32
	noUID    bool // the pcblist has no owner (NetBSD); use the descriptor's
}

// bsdFileRef is one descriptor that refers to a socket.
type bsdFileRef struct {
	pid    int32
	fd     uint32
	uid    uint32 // the descriptor's credentials, when hasUID is set
	hasUID bool
}

const (
	sizeOfXinpgen = 64
	sizeOfXunpgen = 32
	sizeOfXinpcb  = 400
	sizeOfXtcpcb  = 744
	sizeOfXunpcb  = 904
	sizeOfXfile   = 128

	// struct xsocket, from its start
	xsoSo   = 8
	xsoUID  = 120
	xsoType = 156

	// struct xinpcb, from its start
	xiSocket    = 8
	xiFport     = 252 // inp_inc.inc_ie.ie_fport
	xiLport     = 254
	xiFaddr     = 256 // 16 bytes; an IPv4 address is the last 4
	xiLaddr     = 272
	xiVflag     = 392
	inpIPv6Flag = 0x2 // INP_IPV6

	// struct xtcpcb
	xtInp   = 8
	xtState = 568

	// struct xunpcb
	xuAddr   = 152 // struct sockaddr_un, padded to 256 bytes
	xuCaddr  = 408
	xuSocket = 664

	// struct xfile
	xfPid       = 8
	xfFd        = 16
	xfType      = 32
	xfData      = 56
	dtypeSocket = 2
)

// parseFreeBSDPcblist decodes a net.inet.tcp.pcblist, net.inet.udp.pcblist or
// net.local.*.pcblist buffer: a struct xinpgen (xunpgen for local sockets),
// one record per socket, and a closing copy of the header. Each record starts
// with its own length.
func parseFreeBSDPcblist(buf []byte, order binary.ByteOrder, proto pcbProto) ([]bsdPcb, error) {
	recSize, genSize := sizeOfXtcpcb, sizeOfXinpgen
	switch proto {
	case pcbUDP:
		recSize = sizeOfXinpcb
	case pcbUnix:
		recSize, genSize = sizeOfXunpcb, sizeOfXunpgen
	}
	if len(buf) < genSize || order.Uint64(buf) != uint64(genSize) {
		return nil, fmt.Errorf("pcblist: no %d-byte header in %d bytes", genSize, len(buf))
	}
	var ret []bsdPcb
	for off := genSize; ; {
		if len(buf)-off < 8 {
			return nil, fmt.Errorf("pcblist: truncated at offset %d", off)
		}
		n := order.Uint64(buf[off:])
		if n == uint64(genSize) {
			return ret, nil
		}
		if n != uint64(recSize) || len(buf)-off < recSize {
			return nil, fmt.Errorf("pcblist: record of %d bytes at offset %d, want %d", n, off, recSize)
		}
		ret = append(ret, decodeFreeBSDPcb(buf[off:off+recSize], order, proto))
		off += recSize
	}
}

func decodeFreeBSDPcb(rec []byte, order binary.ByteOrder, proto pcbProto) bsdPcb {
	if proto == pcbUnix {
		xso := rec[xuSocket:]
		return bsdPcb{
			so:       order.Uint64(xso[xsoSo:]),
			family:   freebsdAFUnix,
			sockType: uint32(order.Uint16(xso[xsoType:])),
			laddr:    Addr{IP: sockaddrUnPath(rec[xuAddr:xuCaddr])},
			raddr:    Addr{IP: sockaddrUnPath(rec[xuCaddr:xuSocket])},
			status:   "NONE",
			uid:      order.Uint32(xso[xsoUID:]),
		}
	}

	inp := rec
	status := "NONE"
	sockType := uint32(freebsdSockDgram)
	if proto == pcbTCP {
		inp = rec[xtInp : xtInp+sizeOfXinpcb]
		status = bsdTCPStatus(int32(order.Uint32(rec[xtState:])))
		sockType = freebsdSockStream
	}
	xso := inp[xiSocket:]
	p := bsdPcb{
		so:       order.Uint64(xso[xsoSo:]),
		sockType: sockType,
		status:   status,
		uid:      order.Uint32(xso[xsoUID:]),
	}
	// Ports are in network byte order on every arch.
	lport := uint32(binary.BigEndian.Uint16(inp[xiLport:]))
	fport := uint32(binary.BigEndian.Uint16(inp[xiFport:]))
	if inp[xiVflag]&inpIPv6Flag != 0 {
		p.family = freebsdAFInet6
		p.laddr = Addr{IP: inet6String(inp[xiLaddr : xiLaddr+16]), Port: lport}
		p.raddr = Addr{IP: inet6String(inp[xiFaddr : xiFaddr+16]), Port: fport}
	} else {
		p.family = freebsdAFInet
		p.laddr = Addr{IP: net.IP(inp[xiLaddr+12 : xiLaddr+16]).String(), Port: lport}
		p.raddr = Addr{IP: net.IP(inp[xiFaddr+12 : xiFaddr+16]).String(), Port: fport}
	}
	return p
}

// inet6String formats an IPv6 address from a pcb. The kernel keeps the zone
// (interface index) of a link-local address in its second 16-bit word, which
// is not part of the address.
func inet6String(b []byte) string {
	ip := make(net.IP, net.IPv6len)
	copy(ip, b)
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() {
		ip[2], ip[3] = 0, 0
	}
	return ip.String()
}

// sockaddrUnPath returns the path in a struct sockaddr_un, or "" if unbound.
func sockaddrUnPath(b []byte) string {
	sunLen := int(b[0])
	if sunLen <= 2 || sunLen > len(b) {
		return ""
	}
	path := b[2:sunLen]
	if i := bytes.IndexByte(path, 0); i >= 0 {
		path = path[:i]
	}
	return string(path)
}

// parseFreeBSDSocketFiles decodes a kern.file buffer of struct xfile records
// and returns the descriptors that refer to each socket, keyed by the
// socket's kernel address.
func parseFreeBSDSocketFiles(buf []byte, order binary.ByteOrder) (map[uint64][]bsdFileRef, error) {
	if len(buf)%sizeOfXfile != 0 {
		return nil, fmt.Errorf("kern.file: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfXfile)
	}
	ret := map[uint64][]bsdFileRef{}
	for off := 0; off < len(buf); off += sizeOfXfile {
		rec := buf[off : off+sizeOfXfile]
		if order.Uint64(rec) != sizeOfXfile {
			return nil, fmt.Errorf("kern.file: record of %d bytes at offset %d", order.Uint64(rec), off)
		}
		if int16(order.Uint16(rec[xfType:])) != dtypeSocket {
			continue
		}
		fd := int32(order.Uint32(rec[xfFd:]))
		if fd < 0 {
			continue
		}
		so := order.Uint64(rec[xfData:])
		ret[so] = append(ret[so], bsdFileRef{pid: int32(order.Uint32(rec[xfPid:])), fd: uint32(fd)})
	}
	return ret, nil
}

// bsdConnections joins sockets with the descriptors that refer to them.
// A socket held by several processes gives one connection per descriptor, and
// a socket no process holds (TIME_WAIT, for example) gives one with pid 0.
// With pid set, only that process's descriptors are returned. maxConn 0 means
// no limit.
func bsdConnections(pcbs []bsdPcb, files map[uint64][]bsdFileRef, pid int32, maxConn int, skipUids bool) []ConnectionStat {
	var ret []ConnectionStat
	add := func(p *bsdPcb, ref bsdFileRef) bool {
		c := ConnectionStat{
			Fd:     ref.fd,
			Family: p.family,
			Type:   p.sockType,
			Laddr:  p.laddr,
			Raddr:  p.raddr,
			Status: p.status,
			Pid:    ref.pid,
		}
		switch {
		case skipUids:
		case !p.noUID:
			c.Uids = []int32{int32(p.uid)}
		case ref.hasUID:
			c.Uids = []int32{int32(ref.uid)}
		}
		ret = append(ret, c)
		return maxConn > 0 && len(ret) >= maxConn
	}
	for i := range pcbs {
		p := &pcbs[i]
		refs := files[p.so]
		if p.so == 0 || len(refs) == 0 {
			if pid == 0 && add(p, bsdFileRef{}) {
				return ret
			}
			continue
		}
		for _, ref := range refs {
			if pid != 0 && ref.pid != pid {
				continue
			}
			if add(p, ref) {
				return ret
			}
		}
	}
	return ret
}

// bsdTCPStatus names a TCP state (netinet/tcp_fsm.h, the same on every BSD)
// the way gopsutil does on Linux.
func bsdTCPStatus(state int32) string {
	names := [...]string{"CLOSE", "LISTEN", "SYN_SENT", "SYN_RECV", "ESTABLISHED", "CLOSE_WAIT", "FIN_WAIT1", "CLOSING", "LAST_ACK", "FIN_WAIT2", "TIME_WAIT"}
	if state < 0 || int(state) >= len(names) {
		return ""
	}
	return names[state]
}
