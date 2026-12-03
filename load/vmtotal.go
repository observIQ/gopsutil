// SPDX-License-Identifier: BSD-3-Clause

package load

import (
	"encoding/binary"
	"fmt"
)

// vmtotalLayout locates t_rq and t_dw, which are adjacent, in a struct
// vmtotal (sys/vmmeter.h).
type vmtotalLayout struct {
	size  int // sizeof(struct vmtotal)
	rq    int // offset of t_rq
	width int // size of t_rq and t_dw: int16, or long on DragonFly
}

var (
	freebsdVmtotal   = vmtotalLayout{size: 88, rq: 72, width: 2} // FreeBSD 14.5 and 15.1, amd64 and arm64
	uvmVmtotal       = vmtotalLayout{size: 48, rq: 0, width: 2}  // OpenBSD 8.0, NetBSD 11.1
	dragonflyVmtotal = vmtotalLayout{size: 112, rq: 0, width: 8} // DragonFly 6.4 (amd64 only)
)

// parseVmtotal returns the run queue length (t_rq) and the threads in disk
// wait (t_dw) from a struct vmtotal.
func parseVmtotal(buf []byte, order binary.ByteOrder, l vmtotalLayout) (running, blocked int, err error) {
	if len(buf) < l.size {
		return 0, 0, fmt.Errorf("vmtotal: got %d bytes, want %d", len(buf), l.size)
	}
	field := func(off int) int {
		if l.width == 8 {
			return int(int64(order.Uint64(buf[off:])))
		}
		return int(int16(order.Uint16(buf[off:])))
	}
	return max(field(l.rq), 0), max(field(l.rq+l.width), 0), nil
}
