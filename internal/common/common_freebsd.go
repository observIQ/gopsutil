// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || openbsd

package common

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func SysctlUint(mib string) (uint64, error) {
	buf, err := unix.SysctlRaw(mib)
	if err != nil {
		return 0, err
	}
	if len(buf) == 8 { // 64 bit
		return *(*uint64)(unsafe.Pointer(&buf[0])), nil
	}
	if len(buf) == 4 { // 32bit
		t := *(*uint32)(unsafe.Pointer(&buf[0]))
		return uint64(t), nil
	}
	return 0, fmt.Errorf("unexpected size: %s, %d", mib, len(buf))
}

// sysctl calls sysctl(2). Tests replace it.
//
// It takes pointers rather than uintptrs, and it is called through a variable,
// so the compiler cannot see what happens to them and allocates the buffer and
// the length on the heap. On OpenBSD, unix.Syscall6 reaches the kernel through
// Go code that can grow (and so move) the goroutine stack after the arguments
// are converted to uintptr. A length kept on the stack would then be written
// to the old stack and read back as 0.
var sysctl = func(mib []int32, old *byte, oldlen *uint64) unix.Errno {
	_, _, err := unix.Syscall6(
		unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])),
		uintptr(len(mib)),
		uintptr(unsafe.Pointer(old)),
		uintptr(unsafe.Pointer(oldlen)),
		0,
		0)
	runtime.KeepAlive(mib)
	runtime.KeepAlive(old)
	runtime.KeepAlive(oldlen)
	return err
}

func CallSyscall(mib []int32) ([]byte, uint64, error) {
	// get required buffer size
	length := new(uint64)
	if err := sysctl(mib, nil, length); err != 0 {
		return nil, *length, err
	}
	if *length == 0 {
		// The sysctl succeeded with nothing to return (a kernel thread has no
		// arguments, for example). err is errno 0 here, so don't return it.
		return nil, 0, nil
	}
	// get proc info itself
	buf := make([]byte, *length)
	if err := sysctl(mib, &buf[0], length); err != 0 {
		return buf, *length, err
	}

	return buf, *length, nil
}
