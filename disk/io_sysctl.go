// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// sizeOfIoSysctl is sizeof(struct io_sysctl) in NetBSD's sys/iostat.h. The
// struct uses fixed-width fields, so it is the same on every arch.
const sizeOfIoSysctl = 128

// Offsets into struct io_sysctl.
const (
	ioSysctlBusy    = 16 // int32_t busy: operations in flight
	ioSysctlType    = 20 // int32_t type
	ioSysctlTimeSec = 64 // u_int32_t time_sec: time busy
	ioSysctlTimeUs  = 68 // u_int32_t time_usec
	ioSysctlRxfer   = 72 // u_int64_t rxfer
	ioSysctlRbytes  = 80 // u_int64_t rbytes
	ioSysctlWxfer   = 88 // u_int64_t wxfer
	ioSysctlWbytes  = 96 // u_int64_t wbytes

	ioStatDisk = 0 // IOSTAT_DISK; tapes and NFS mounts are skipped
)

// parseIoSysctl converts a NetBSD hw.iostats buffer to IOCountersStat
// values, one per disk. The kernel keeps no per-direction time, so ReadTime
// and WriteTime stay 0.
func parseIoSysctl(buf []byte, order binary.ByteOrder) ([]IOCountersStat, error) {
	if len(buf)%sizeOfIoSysctl != 0 {
		return nil, fmt.Errorf("hw.iostats: %d bytes is not a whole number of %d-byte records", len(buf), sizeOfIoSysctl)
	}
	var ret []IOCountersStat
	for off := 0; off < len(buf); off += sizeOfIoSysctl {
		r := buf[off : off+sizeOfIoSysctl]
		if int32(order.Uint32(r[ioSysctlType:])) != ioStatDisk {
			continue
		}
		name, _, _ := bytes.Cut(r[:16], []byte{0})
		ret = append(ret, IOCountersStat{
			Name:           string(name),
			ReadCount:      order.Uint64(r[ioSysctlRxfer:]),
			ReadBytes:      order.Uint64(r[ioSysctlRbytes:]),
			WriteCount:     order.Uint64(r[ioSysctlWxfer:]),
			WriteBytes:     order.Uint64(r[ioSysctlWbytes:]),
			IoTime:         uint64(order.Uint32(r[ioSysctlTimeSec:]))*1000 + uint64(order.Uint32(r[ioSysctlTimeUs:]))/1000,
			IopsInProgress: uint64(max(int32(order.Uint32(r[ioSysctlBusy:])), 0)),
		})
	}
	return ret, nil
}
