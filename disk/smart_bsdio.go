// SPDX-License-Identifier: BSD-3-Clause
//go:build (freebsd && (amd64 || 386 || arm64 || arm)) || (dragonfly && amd64) || (netbsd && amd64) || (openbsd && amd64) || (solaris && amd64) || aix

package disk

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// bsdErrno maps an ioctl or open error. Permission errors keep matching
// os.ErrPermission; "this node has no such ioctl" becomes
// ErrSMARTNotSupported.
func bsdErrno(err error) error {
	if err == nil {
		return nil
	}
	var errno unix.Errno
	if errors.As(err, &errno) {
		switch errno {
		case unix.ENOTTY, unix.EINVAL, unix.EOPNOTSUPP, unix.ENODEV, unix.ENXIO:
			return fmt.Errorf("%w (%w)", ErrSMARTNotSupported, errno)
		}
	}
	return err
}

func bsdOpen(path string, mode int) (int, error) {
	fd, err := unix.Open(path, mode|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return fd, nil
}

func bsdDataAddr(pin *runtime.Pinner, data []byte) uint64 {
	if len(data) == 0 {
		return 0
	}
	pin.Pin(&data[0])
	return uint64(uintptr(unsafe.Pointer(&data[0])))
}
