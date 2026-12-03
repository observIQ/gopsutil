// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package load

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// procsCreated sums the fork, vfork and rfork counters, as on FreeBSD.
// Kernel threads are counted apart in v_kthreads and are left out.
func procsCreated() (int, error) {
	total := 0
	for _, name := range []string{"vm.stats.vm.v_forks", "vm.stats.vm.v_vforks", "vm.stats.vm.v_rforks"} {
		v, err := unix.SysctlUint32(name)
		if err != nil {
			return 0, err
		}
		total += int(v)
	}
	return total, nil
}

// vmtotal reads struct vmtotal, whose counters are longs on DragonFly.
func vmtotal() ([]byte, vmtotalLayout, error) {
	b, err := unix.SysctlRaw("vm.vmtotal")
	return b, dragonflyVmtotal, err
}

// parseLoadavg decodes struct loadavg, whose averages are uint64_t on
// DragonFly (sys/resource.h).
func parseLoadavg(b []byte) ([3]uint64, int64, error) {
	type loadavg struct {
		load  [3]uint64
		scale int64
	}
	if len(b) < int(unsafe.Sizeof(loadavg{})) {
		return [3]uint64{}, 0, fmt.Errorf("vm.loadavg: got %d bytes", len(b))
	}
	l := *(*loadavg)(unsafe.Pointer(&b[0]))
	return l.load, l.scale, nil
}
