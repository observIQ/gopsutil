// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package common

import (
	"errors"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func sysctl(mib []int32, old *byte, oldlen *uintptr) error {
	_, _, errno := unix.Syscall6(unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		uintptr(unsafe.Pointer(old)), uintptr(unsafe.Pointer(oldlen)), 0, 0)
	runtime.KeepAlive(mib)
	runtime.KeepAlive(old)
	runtime.KeepAlive(oldlen)
	if errno != 0 {
		return errno
	}
	return nil
}

// CallSyscall reads a sysctl by MIB. It retries when the data grows between
// the size query and the read, as kern.proc and kern.file can.
//
// The kern.proc.args and kern.proc.cwd handlers report a length of 0 to the
// size query but return data when given a buffer, so a 0 length is followed
// by a read into a buffer that doubles until the data fits.
func CallSyscall(mib []int32) ([]byte, uint64, error) {
	for range 5 {
		n := new(uintptr)
		if err := sysctl(mib, nil, n); err != nil {
			return nil, 0, err
		}
		if *n == 0 {
			return readUnsized(mib)
		}
		*n += *n / 8
		buf := make([]byte, *n)
		if err := sysctl(mib, &buf[0], n); err != nil {
			if errors.Is(err, unix.ENOMEM) {
				continue
			}
			return nil, 0, err
		}
		return buf, uint64(*n), nil
	}
	return nil, 0, unix.ENOMEM
}

func readUnsized(mib []int32) ([]byte, uint64, error) {
	for size := uintptr(4096); size <= 1<<20; size *= 2 {
		n := new(uintptr)
		*n = size
		buf := make([]byte, size)
		if err := sysctl(mib, &buf[0], n); err != nil {
			if errors.Is(err, unix.ENOMEM) {
				continue
			}
			return nil, 0, err
		}
		if *n == 0 {
			return nil, 0, nil
		}
		return buf, uint64(*n), nil
	}
	return nil, 0, unix.ENOMEM
}
