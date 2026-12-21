// SPDX-License-Identifier: BSD-3-Clause
//go:build (freebsd && (amd64 || 386 || arm64 || arm)) || (dragonfly && amd64) || (netbsd && amd64)

package disk

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

func bsdIoctl(fd int, req uint64, arg []byte) error {
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(unsafe.Pointer(&arg[0]))); errno != 0 {
		return bsdErrno(errno)
	}
	return nil
}
