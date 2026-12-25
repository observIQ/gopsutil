// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package disk

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The kernel can count more file systems than it returns, and a mount can be read-only.
func TestPartitionsWithContext_CountAndReadOnly(t *testing.T) {
	orig := getfsstat
	t.Cleanup(func() { getfsstat = orig })
	getfsstat = func(buf []unix.Statfs_t, _ int) (int, error) {
		if buf == nil {
			return 3, nil
		}
		mounts := []struct {
			device, mountpoint string
			readOnly           bool
		}{{"/dev/sd0a", "/", false}, {"/dev/cd0a", "/mnt", true}}
		for i, m := range mounts {
			copy(buf[i].F_mntfromname[:], m.device)
			copy(buf[i].F_mntonname[:], m.mountpoint)
			copy(buf[i].F_fstypename[:], "ffs")
			if m.readOnly {
				buf[i].F_flags |= unix.MNT_RDONLY
			}
		}
		return len(mounts), nil
	}

	got, err := PartitionsWithContext(context.Background(), true)
	require.NoError(t, err)
	assert.Equal(t, []PartitionStat{
		{Device: "/dev/sd0a", Mountpoint: "/", Fstype: "ffs", Opts: []string{"rw"}},
		{Device: "/dev/cd0a", Mountpoint: "/mnt", Fstype: "ffs", Opts: []string{"ro"}},
	}, got)
}

func TestPartitionsWithContext_Live(t *testing.T) {
	got, err := PartitionsWithContext(context.Background(), true)
	require.NoError(t, err)
	require.NotEmpty(t, got)
	for _, p := range got {
		assert.NotEmpty(t, p.Mountpoint, "%+v", p)
		assert.NotEmpty(t, p.Fstype, "%+v", p)
		// An entry that the kernel didn't fill holds only NULs
		assert.NotContains(t, p.Mountpoint, "\x00")
		assert.NotContains(t, p.Fstype, "\x00")
	}
}
