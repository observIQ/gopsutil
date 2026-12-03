// SPDX-License-Identifier: BSD-3-Clause

package load

import (
	"encoding/binary"
	"fmt"
)

// struct vmtotal (sys/vmmeter.h) layouts. t_rq and t_dw are int16 in each.
const (
	sizeOfFreeBSDVmtotal = 88 // FreeBSD 14.5 and 15.1, amd64 and arm64
	freebsdVmtotalRq     = 72
	sizeOfVmtotal        = 48 // OpenBSD 8.0, NetBSD 11.1
	vmtotalRq            = 0
)

// parseVmtotal returns the run queue length (t_rq) and the threads in disk
// wait (t_dw) from a struct vmtotal whose t_rq is at rqOffset.
func parseVmtotal(buf []byte, order binary.ByteOrder, rqOffset, size int) (running, blocked int, err error) {
	if len(buf) < size {
		return 0, 0, fmt.Errorf("vmtotal: got %d bytes, want %d", len(buf), size)
	}
	rq := int(int16(order.Uint16(buf[rqOffset:])))
	dw := int(int16(order.Uint16(buf[rqOffset+2:])))
	return max(rq, 0), max(dw, 0), nil
}
