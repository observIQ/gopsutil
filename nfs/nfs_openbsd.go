// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package nfs

import (
	"context"
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// nfsStatsMib is vfs.nfs.nfsstats: CTL_VFS, the NFS file system type and
// NFS_NFSSTATS.
var nfsStatsMib = []int32{10, 2, 1}

func statsWithContext(context.Context) (*StatsStat, error) {
	buf, _, err := common.CallSyscall(nfsStatsMib)
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOTDIR) {
		return nil, ErrNotAvailable // a kernel without NFS
	}
	if err != nil {
		return nil, err
	}
	return decodeOpenBSD(buf, binary.NativeEndian)
}
