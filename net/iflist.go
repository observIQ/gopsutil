// SPDX-License-Identifier: BSD-3-Clause

package net

import (
	"encoding/binary"
	"fmt"
)

// FreeBSD's struct if_msghdr and struct if_data (net/if.h) use fixed-width
// fields, so their layout is the same on every arch. The offsets come from
// offsetof() on FreeBSD 14.5 (amd64) and 15.1 (amd64 and arm64), which agree.
const (
	freebsdRTMVersion = 5  // RTM_VERSION
	freebsdRTMIfinfo  = 14 // RTM_IFINFO
	freebsdRTAIfp     = 0x10
	freebsdAFLink     = 18
	sizeOfIfMsghdr    = 168
	ifmAddrs          = 4
	ifmData           = 16 // struct if_data
	ifiIpackets       = ifmData + 24
	ifiIerrors        = ifmData + 32
	ifiOpackets       = ifmData + 40
	ifiOerrors        = ifmData + 48
	ifiIbytes         = ifmData + 64
	ifiObytes         = ifmData + 72
	ifiIqdrops        = ifmData + 96
	ifiOqdrops        = ifmData + 104
	sdlNlen           = 5
	sdlData           = 8
	sizeOfRtMsgHeader = 4 // msglen, version, type
)

// parseFreeBSDIflist decodes a NET_RT_IFLIST routing sysctl buffer into
// per-interface counters, the values netstat -ibdnW shows on each <Link#N>
// row. The buffer holds one RTM_IFINFO message per interface, each followed
// by its RTM_NEWADDR messages, which are skipped. The name comes from the
// sockaddr_dl that follows struct if_msghdr.
func parseFreeBSDIflist(buf []byte, order binary.ByteOrder) ([]IOCountersStat, error) {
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
		if msg[2] != freebsdRTMVersion || msg[3] != freebsdRTMIfinfo {
			continue
		}
		if msglen < sizeOfIfMsghdr {
			return nil, fmt.Errorf("iflist: RTM_IFINFO of %d bytes", msglen)
		}
		name := ""
		if int32(order.Uint32(msg[ifmAddrs:]))&freebsdRTAIfp != 0 {
			sdl := msg[sizeOfIfMsghdr:]
			if len(sdl) > sdlData && sdl[1] == freebsdAFLink {
				if end := sdlData + int(sdl[sdlNlen]); end <= len(sdl) {
					name = string(sdl[sdlData:end])
				}
			}
		}
		u64 := func(o int) uint64 { return order.Uint64(msg[o:]) }
		ret = append(ret, IOCountersStat{
			Name:        name,
			PacketsRecv: u64(ifiIpackets),
			Errin:       u64(ifiIerrors),
			PacketsSent: u64(ifiOpackets),
			Errout:      u64(ifiOerrors),
			BytesRecv:   u64(ifiIbytes),
			BytesSent:   u64(ifiObytes),
			Dropin:      u64(ifiIqdrops),
			Dropout:     u64(ifiOqdrops),
		})
	}
	return ret, nil
}
