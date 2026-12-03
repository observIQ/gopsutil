// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package common

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// sysctlSyscall6 issues the raw sysctl syscall. Tests replace it.
var sysctlSyscall6 = unix.Syscall6

func CallSyscall(mib []int32) ([]byte, uint64, error) {
	mibptr := unsafe.Pointer(&mib[0])
	miblen := uint64(len(mib))

	// get required buffer size
	length := uint64(0)
	_, _, err := sysctlSyscall6(
		unix.SYS___SYSCTL,
		uintptr(mibptr),
		uintptr(miblen),
		0,
		uintptr(unsafe.Pointer(&length)),
		0,
		0)
	if err != 0 {
		var b []byte
		return b, length, err
	}
	if length == 0 {
		// The sysctl succeeded with nothing to return (a kernel thread has no
		// arguments, for example). err is errno 0 here, so don't return it.
		var b []byte
		return b, length, nil
	}
	// get proc info itself
	buf := make([]byte, length)
	_, _, err = sysctlSyscall6(
		unix.SYS___SYSCTL,
		uintptr(mibptr),
		uintptr(miblen),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&length)),
		0,
		0)
	if err != 0 {
		return buf, length, err
	}

	return buf, length, nil
}
