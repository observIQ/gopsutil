// SPDX-License-Identifier: BSD-3-Clause

package disk

import (
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// kern.devstat.all on DragonFly is a long generation count followed by an
// array of struct devstat (sys/devicestat.h, DEVSTAT_VERSION 4). Offsets are
// from DragonFly 6.4 amd64, DragonFly's only arch.
const (
	dflyDevstatGeneration = 8
	sizeOfDflyDevstat     = 200

	dflyDevstatName       = 12 // char device_name[16]
	dflyDevstatUnit       = 28 // int
	dflyDevstatBytesRead  = 32 // uint64
	dflyDevstatBytesWrite = 40
	dflyDevstatNumReads   = 56
	dflyDevstatNumWrites  = 64
	dflyDevstatBusyCount  = 88  // int32, transactions outstanding
	dflyDevstatBusyTime   = 136 // struct timeval
)

// parseDragonFlyDevstat decodes kern.devstat.all, the data iostat(8) reads.
// DragonFly keeps no per-direction service times, so ReadTime and WriteTime
// stay 0.
func parseDragonFlyDevstat(buf []byte, order binary.ByteOrder) ([]IOCountersStat, error) {
	if len(buf) < dflyDevstatGeneration || (len(buf)-dflyDevstatGeneration)%sizeOfDflyDevstat != 0 {
		return nil, fmt.Errorf("kern.devstat.all: %d bytes is not a generation and whole %d-byte entries", len(buf), sizeOfDflyDevstat)
	}
	var ret []IOCountersStat
	for off := dflyDevstatGeneration; off < len(buf); off += sizeOfDflyDevstat {
		d := buf[off : off+sizeOfDflyDevstat]
		name := common.ByteToString(d[dflyDevstatName:dflyDevstatUnit]) +
			strconv.Itoa(int(int32(order.Uint32(d[dflyDevstatUnit:]))))
		sec := order.Uint64(d[dflyDevstatBusyTime:])
		usec := order.Uint64(d[dflyDevstatBusyTime+8:])
		ret = append(ret, IOCountersStat{
			Name:           name,
			ReadCount:      order.Uint64(d[dflyDevstatNumReads:]),
			WriteCount:     order.Uint64(d[dflyDevstatNumWrites:]),
			ReadBytes:      order.Uint64(d[dflyDevstatBytesRead:]),
			WriteBytes:     order.Uint64(d[dflyDevstatBytesWrite:]),
			IoTime:         sec*1000 + usec/1000,
			IopsInProgress: uint64(max(int32(order.Uint32(d[dflyDevstatBusyCount:])), 0)),
		})
	}
	return ret, nil
}
