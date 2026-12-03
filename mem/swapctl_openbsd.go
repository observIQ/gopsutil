// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && !ppc64

package mem

import (
	"syscall"
	"unsafe"
)

// OpenBSD only allows system calls from libc, and Go reaches libc without cgo
// through the runtime's syscall.syscall and an assembly trampoline per
// function, the way golang.org/x/sys/unix does. x/sys/unix has no swapctl, so
// this package declares its own.

// Implemented in the runtime package (runtime/sys_openbsd3.go).
//
//go:linkname syscallSyscall syscall.syscall
func syscallSyscall(fn, a1, a2, a3 uintptr) (r1, r2 uintptr, err syscall.Errno)

var libcSwapctlTrampolineAddr uintptr

//go:cgo_import_dynamic libc_swapctl swapctl "libc.so"

// swapctl calls swapctl(2).
func swapctl(cmd int, arg unsafe.Pointer, misc int) (int, error) {
	r, _, errno := syscallSyscall(libcSwapctlTrampolineAddr, uintptr(cmd), uintptr(arg), uintptr(misc))
	if errno != 0 {
		return 0, errno
	}
	return int(r), nil
}
