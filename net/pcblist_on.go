// SPDX-License-Identifier: BSD-3-Clause

package net

import (
	"encoding/binary"
	"fmt"
	"net"
)

// OpenBSD and NetBSD use the same address family numbers.
const (
	onAFUnix  = 1
	onAFInet  = 2
	onAFInet6 = 24
)

// NetBSD's struct kinfo_pcb (sys/socket.h) and struct kinfo_file
// (sys/sysctl.h) use fixed-width fields, so their layout is the same on every
// arch. The offsets come from offsetof() on NetBSD 11.1 (amd64).
const (
	sizeOfKinfoPcb = 640
	kpSockaddr     = 16 // ki_sockaddr
	kpFamily       = 24
	kpType         = 28
	kpTstate       = 48
	kpSrc          = 72  // ki_s, a sockaddr padded to 264 bytes
	kpDst          = 336 // ki_d

	sizeOfNetBSDKinfoFile = 120
	nkfFtype              = 16
	nkfFuid               = 40
	nkfFdata              = 64
	nkfPid                = 104
	nkfFd                 = 108
)

// parseNetBSDPcblist decodes a net.*.pcblist buffer of struct kinfo_pcb
// records. kinfo_pcb has no owner, so the uid comes from the descriptors.
func parseNetBSDPcblist(buf []byte, order binary.ByteOrder) ([]bsdPcb, error) {
	if len(buf)%sizeOfKinfoPcb != 0 {
		return nil, fmt.Errorf("pcblist: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfKinfoPcb)
	}
	ret := make([]bsdPcb, 0, len(buf)/sizeOfKinfoPcb)
	for off := 0; off < len(buf); off += sizeOfKinfoPcb {
		rec := buf[off : off+sizeOfKinfoPcb]
		family := order.Uint32(rec[kpFamily:])
		sockType := order.Uint32(rec[kpType:])
		p := bsdPcb{
			so:       order.Uint64(rec[kpSockaddr:]),
			family:   family,
			sockType: sockType,
			laddr:    onSockaddr(rec[kpSrc:kpDst], family),
			raddr:    onSockaddr(rec[kpDst:kpDst+264], family),
			status:   "NONE",
			noUID:    true,
		}
		if family != onAFUnix && sockType == onSockStream {
			p.status = bsdTCPStatus(int32(order.Uint32(rec[kpTstate:])))
		}
		ret = append(ret, p)
	}
	return ret, nil
}

const (
	onSockStream = 1
	onSockDgram  = 2
)

// onSockaddr decodes a sockaddr from a kinfo_pcb. An unset address (a
// listening socket's remote end) is the family's unspecified address.
func onSockaddr(b []byte, family uint32) Addr {
	switch family {
	case onAFUnix:
		if b[1] != onAFUnix {
			return Addr{}
		}
		return Addr{IP: sockaddrUnPath(b)}
	case onAFInet:
		if b[1] != onAFInet {
			return Addr{IP: "0.0.0.0"}
		}
		return Addr{IP: net.IP(b[4:8]).String(), Port: uint32(binary.BigEndian.Uint16(b[2:]))}
	case onAFInet6:
		if b[1] != onAFInet6 {
			return Addr{IP: "::"}
		}
		return Addr{IP: inet6String(b[8:24]), Port: uint32(binary.BigEndian.Uint16(b[2:]))}
	}
	return Addr{}
}

// parseNetBSDSocketFiles decodes a kern.file2 buffer of struct kinfo_file
// records and returns the descriptors that refer to each socket, keyed by
// the socket's kernel address (ki_fdata, the same value as ki_sockaddr).
func parseNetBSDSocketFiles(buf []byte, order binary.ByteOrder) (map[uint64][]bsdFileRef, error) {
	if len(buf)%sizeOfNetBSDKinfoFile != 0 {
		return nil, fmt.Errorf("kern.file2: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfNetBSDKinfoFile)
	}
	ret := map[uint64][]bsdFileRef{}
	for off := 0; off < len(buf); off += sizeOfNetBSDKinfoFile {
		rec := buf[off : off+sizeOfNetBSDKinfoFile]
		if order.Uint32(rec[nkfFtype:]) != dtypeSocket {
			continue
		}
		fd := int32(order.Uint32(rec[nkfFd:]))
		if fd < 0 {
			continue
		}
		so := order.Uint64(rec[nkfFdata:])
		ret[so] = append(ret[so], bsdFileRef{
			pid:    int32(order.Uint32(rec[nkfPid:])),
			fd:     uint32(fd),
			uid:    order.Uint32(rec[nkfFuid:]),
			hasUID: true,
		})
	}
	return ret, nil
}

// OpenBSD's struct kinfo_file (sys/sysctl.h) carries the socket's addresses
// and TCP state itself, so one record describes a whole connection. Its
// fields are fixed-width; the offsets come from offsetof() on OpenBSD 8.0
// (amd64).
const (
	sizeOfOpenBSDKinfoFile = 632
	okfType                = 16 // f_type
	okfUID                 = 40 // f_uid
	okfSoType              = 272
	okfSoFamily            = 292
	okfLport               = 304 // inp_lport, a network-order short in a uint32
	okfLaddr               = 308 // inp_laddru, 16 bytes; IPv4 is the first 4
	okfFport               = 324
	okfFaddr               = 328
	okfPid                 = 376 // p_pid
	okfFd                  = 380 // fd_fd
	okfUnpPath             = 488 // unp_path, KI_UNPPATHLEN (104) bytes
	okfTstate              = 596
	kiUnpPathLen           = 104
)

// openbsdSocket is one socket record from OpenBSD's kern.file.
type openbsdSocket struct {
	family   uint32
	sockType uint32
	laddr    Addr
	raddr    Addr
	status   string
	pid      int32
	fd       uint32
	uid      uint32
}

// key identifies a connection without kernel addresses, which OpenBSD hides
// from non-root callers.
func (s *openbsdSocket) key() openbsdSocket {
	return openbsdSocket{family: s.family, sockType: s.sockType, laddr: s.laddr, raddr: s.raddr, status: s.status}
}

// parseOpenBSDSockets decodes a kern.file buffer of struct kinfo_file records
// and returns its inet, inet6 and unix sockets.
func parseOpenBSDSockets(buf []byte, order binary.ByteOrder) ([]openbsdSocket, error) {
	if len(buf)%sizeOfOpenBSDKinfoFile != 0 {
		return nil, fmt.Errorf("kern.file: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfOpenBSDKinfoFile)
	}
	// The ports are network-order shorts stored as native integers.
	port := func(rec []byte, off int) uint32 {
		var b [2]byte
		order.PutUint16(b[:], uint16(order.Uint32(rec[off:])))
		return uint32(binary.BigEndian.Uint16(b[:]))
	}
	var ret []openbsdSocket
	for off := 0; off < len(buf); off += sizeOfOpenBSDKinfoFile {
		rec := buf[off : off+sizeOfOpenBSDKinfoFile]
		if order.Uint32(rec[okfType:]) != dtypeSocket {
			continue
		}
		s := openbsdSocket{
			family:   order.Uint32(rec[okfSoFamily:]),
			sockType: order.Uint32(rec[okfSoType:]),
			status:   "NONE",
			pid:      int32(order.Uint32(rec[okfPid:])),
			uid:      order.Uint32(rec[okfUID:]),
		}
		if fd := int32(order.Uint32(rec[okfFd:])); fd >= 0 {
			s.fd = uint32(fd)
		}
		switch s.family {
		case onAFUnix:
			s.laddr = Addr{IP: cString(rec[okfUnpPath : okfUnpPath+kiUnpPathLen])}
		case onAFInet:
			s.laddr = Addr{IP: net.IP(rec[okfLaddr : okfLaddr+4]).String(), Port: port(rec, okfLport)}
			s.raddr = Addr{IP: net.IP(rec[okfFaddr : okfFaddr+4]).String(), Port: port(rec, okfFport)}
		case onAFInet6:
			s.laddr = Addr{IP: inet6String(rec[okfLaddr : okfLaddr+16]), Port: port(rec, okfLport)}
			s.raddr = Addr{IP: inet6String(rec[okfFaddr : okfFaddr+16]), Port: port(rec, okfFport)}
		default:
			continue
		}
		if s.family != onAFUnix && s.sockType == onSockStream {
			s.status = bsdTCPStatus(int32(order.Uint32(rec[okfTstate:])))
		}
		ret = append(ret, s)
	}
	return ret, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// openbsdConnections joins two kern.file reads: held, the descriptors of
// every process (KERN_FILE_BYPID), and all, every socket once
// (KERN_FILE_BYFILE), which also lists sockets no process holds, such as
// TIME_WAIT. Each descriptor gives a connection. A socket in all that no
// descriptor accounts for gives one with pid 0 and no uid. With pid set,
// only that process's descriptors are returned. maxConn 0 means no limit.
func openbsdConnections(held, all []openbsdSocket, pid int32, maxConn int, skipUids bool) []ConnectionStat {
	var ret []ConnectionStat
	add := func(s *openbsdSocket, uid bool) bool {
		c := ConnectionStat{
			Fd:     s.fd,
			Family: s.family,
			Type:   s.sockType,
			Laddr:  s.laddr,
			Raddr:  s.raddr,
			Status: s.status,
			Pid:    s.pid,
		}
		if uid && !skipUids {
			c.Uids = []int32{int32(s.uid)}
		}
		ret = append(ret, c)
		return maxConn > 0 && len(ret) >= maxConn
	}
	heldCount := map[openbsdSocket]int{}
	for i := range held {
		heldCount[held[i].key()]++
		if pid != 0 && held[i].pid != pid {
			continue
		}
		if add(&held[i], true) {
			return ret
		}
	}
	if pid != 0 {
		return ret
	}
	for i := range all {
		k := all[i].key()
		if heldCount[k] > 0 {
			heldCount[k]--
			continue
		}
		unheld := all[i]
		unheld.pid, unheld.fd = 0, 0
		if add(&unheld, false) {
			return ret
		}
	}
	return ret
}
