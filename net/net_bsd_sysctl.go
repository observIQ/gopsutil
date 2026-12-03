// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || netbsd

package net

import (
	"errors"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// sysctlRetry reads a sysctl, retrying when it grew between the size query
// and the read.
func sysctlRetry(read func() ([]byte, error)) ([]byte, error) {
	var err error
	for range 5 {
		var b []byte
		b, err = read()
		if !errors.Is(err, unix.ENOMEM) {
			return b, err
		}
	}
	return nil, err
}

// sysctlMib reads a sysctl by its numeric name, retrying as sysctlRetry does.
func sysctlMib(mib []int32) ([]byte, error) {
	return sysctlRetry(func() ([]byte, error) {
		buf, n, err := common.CallSyscall(mib)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(buf)) {
			n = uint64(len(buf))
		}
		return buf[:n], nil
	})
}
