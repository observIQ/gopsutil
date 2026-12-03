// SPDX-License-Identifier: BSD-3-Clause

package net

import (
	"encoding/binary"
	"fmt"
)

// iflistLayout describes a BSD struct if_msghdr and the struct if_data inside
// it. These use fixed-width fields, so one layout holds for every arch of an
// OS. Offsets are in bytes from the start of the message; oqdrops is 0 when
// the OS has no ifi_oqdrops.
type iflistLayout struct {
	version, ifinfo byte // RTM_VERSION, RTM_IFINFO
	addrs           int  // ifm_addrs
	hdrlen          int  // ifm_hdrlen, or 0 when the header has a fixed size
	size            int  // sizeof(struct if_msghdr)

	ipackets, ierrors, opackets, oerrors int
	ibytes, obytes, iqdrops, oqdrops     int
}

// The offsets come from offsetof() on FreeBSD 14.5 (amd64) and 15.1 (amd64
// and arm64), OpenBSD 8.0 (amd64), NetBSD 11.1 (amd64) and DragonFly 6.4
// (amd64, its only arch). They match the
// x/sys/unix IfMsghdr types for the other archs.
var (
	freebsdIflist = iflistLayout{
		version: 5, ifinfo: 14, addrs: 4, size: 168,
		ipackets: 16 + 24, ierrors: 16 + 32, opackets: 16 + 40, oerrors: 16 + 48,
		ibytes: 16 + 64, obytes: 16 + 72, iqdrops: 16 + 96, oqdrops: 16 + 104,
	}
	openbsdIflist = iflistLayout{
		version: 5, ifinfo: 14, addrs: 12, hdrlen: 4, size: 168,
		ipackets: 24 + 24, ierrors: 24 + 32, opackets: 24 + 40, oerrors: 24 + 48,
		ibytes: 24 + 64, obytes: 24 + 72, iqdrops: 24 + 96, oqdrops: 24 + 104,
	}
	dragonflyIflist = iflistLayout{
		version: 7, ifinfo: 14, addrs: 12, size: 176,
		ipackets: 16 + 40, ierrors: 16 + 48, opackets: 16 + 56, oerrors: 16 + 64,
		ibytes: 16 + 80, obytes: 16 + 88, iqdrops: 16 + 112, oqdrops: 16 + 136,
	}
	netbsdIflist = iflistLayout{
		version: 4, ifinfo: 20, addrs: 4, size: 152,
		ipackets: 16 + 32, ierrors: 16 + 40, opackets: 16 + 48, oerrors: 16 + 56,
		ibytes: 16 + 72, obytes: 16 + 80, iqdrops: 16 + 104,
	}
)

const (
	rtaIfp            = 0x10 // RTA_IFP
	afLink            = 18   // AF_LINK
	sdlNlen           = 5
	sdlData           = 8
	sizeOfRtMsgHeader = 4 // msglen, version, type
)

// parseIflist decodes a NET_RT_IFLIST routing sysctl buffer into
// per-interface counters, the values netstat -i shows on each <Link> row. The
// buffer holds one RTM_IFINFO message per interface, each followed by its
// RTM_NEWADDR messages, which are skipped. The name comes from the
// sockaddr_dl that follows struct if_msghdr.
func parseIflist(buf []byte, order binary.ByteOrder, l iflistLayout) ([]IOCountersStat, error) {
	var ret []IOCountersStat
	for off := 0; off < len(buf); {
		if len(buf)-off < sizeOfRtMsgHeader {
			return nil, fmt.Errorf("iflist: truncated header at offset %d", off)
		}
		msglen := int(order.Uint16(buf[off:]))
		if msglen < sizeOfRtMsgHeader || msglen > len(buf)-off {
			return nil, fmt.Errorf("iflist: message length %d at offset %d", msglen, off)
		}
		msg := buf[off : off+msglen]
		off += msglen
		if msg[2] != l.version || msg[3] != l.ifinfo {
			continue
		}
		if msglen < l.size {
			return nil, fmt.Errorf("iflist: RTM_IFINFO of %d bytes", msglen)
		}
		hdr := l.size
		if l.hdrlen != 0 {
			hdr = int(order.Uint16(msg[l.hdrlen:]))
		}
		name := ""
		if int32(order.Uint32(msg[l.addrs:]))&rtaIfp != 0 && hdr < msglen {
			sdl := msg[hdr:]
			if len(sdl) > sdlData && sdl[1] == afLink {
				if end := sdlData + int(sdl[sdlNlen]); end <= len(sdl) {
					name = string(sdl[sdlData:end])
				}
			}
		}
		u64 := func(o int) uint64 { return order.Uint64(msg[o:]) }
		c := IOCountersStat{
			Name:        name,
			PacketsRecv: u64(l.ipackets),
			Errin:       u64(l.ierrors),
			PacketsSent: u64(l.opackets),
			Errout:      u64(l.oerrors),
			BytesRecv:   u64(l.ibytes),
			BytesSent:   u64(l.obytes),
			Dropin:      u64(l.iqdrops),
		}
		if l.oqdrops != 0 {
			c.Dropout = u64(l.oqdrops)
		}
		ret = append(ret, c)
	}
	return ret, nil
}
