// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd || netbsd

package load

import (
	"fmt"
	"unsafe"
)

// parseLoadavg decodes struct loadavg (sys/resource.h): fixpt_t ldavg[3] and
// long fscale. The approach comes from
// https://github.com/prometheus/node_exporter/blob/master/collector/loadavg_freebsd.go
func parseLoadavg(b []byte) ([3]uint64, int64, error) {
	type loadavg struct {
		load  [3]uint32
		scale int
	}
	if len(b) < int(unsafe.Sizeof(loadavg{})) {
		return [3]uint64{}, 0, fmt.Errorf("vm.loadavg: got %d bytes", len(b))
	}
	l := *(*loadavg)(unsafe.Pointer(&b[0]))
	return [3]uint64{uint64(l.load[0]), uint64(l.load[1]), uint64(l.load[2])}, int64(l.scale), nil
}
