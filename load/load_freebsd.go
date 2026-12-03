// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package load

import "golang.org/x/sys/unix"

var sysctlUint32 = unix.SysctlUint32

// procsCreated sums the fork, vfork and rfork counters. Kernel threads are
// counted apart in v_kthreads and are left out.
func procsCreated() (int, error) {
	total := 0
	for _, name := range []string{"vm.stats.vm.v_forks", "vm.stats.vm.v_vforks", "vm.stats.vm.v_rforks"} {
		v, err := sysctlUint32(name)
		if err != nil {
			return 0, err
		}
		total += int(v)
	}
	return total, nil
}

// vmtotal reads struct vmtotal.
func vmtotal() ([]byte, int, int, error) {
	b, err := unix.SysctlRaw("vm.vmtotal")
	return b, freebsdVmtotalRq, sizeOfFreeBSDVmtotal, err
}
