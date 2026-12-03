// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package load

import (
	"encoding/binary"

	"golang.org/x/sys/unix"
)

func procsCreated() (int, error) {
	b, err := unix.SysctlRaw("kern.forkstat")
	if err != nil {
		return 0, err
	}
	return parseForkstat(b, binary.NativeEndian)
}
