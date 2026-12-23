// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package nfs

import (
	"context"
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

func statsWithContext(context.Context) (*StatsStat, error) {
	buf, err := unix.SysctlRaw("vfs.nfs.nfsstats")
	if errors.Is(err, unix.ENOENT) {
		return nil, ErrNotAvailable // the nfs module is not loaded
	}
	if err != nil {
		return nil, err
	}
	return decodeDragonFly(buf, binary.NativeEndian)
}
