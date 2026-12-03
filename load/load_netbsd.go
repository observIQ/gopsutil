// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package load

import "golang.org/x/sys/unix"

var sysctlUvmexp = unix.SysctlUvmexp

// procsCreated returns the uvmexp fork counter, which counts every fork.
func procsCreated() (int, error) {
	u, err := sysctlUvmexp("vm.uvmexp2")
	if err != nil {
		return 0, err
	}
	return int(u.Forks), nil
}

// vmtotal reads struct vmtotal (CTL_VM, VM_METER).
func vmtotal() ([]byte, int, int, error) {
	b, err := unix.SysctlRaw("vm.vmmeter")
	return b, vmtotalRq, sizeOfVmtotal, err
}
