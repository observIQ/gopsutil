// SPDX-License-Identifier: BSD-3-Clause
package disk

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// statvfs inode counts are real on illumos (ZFS reports allocated plus available objects).
func TestSunOSUsage(t *testing.T) {
	u := sunosUsage("/", "zfs", 1000, 400, 400, 4096, 2000, 1500)
	assert.Equal(t, uint64(1000*4096), u.Total)
	assert.Equal(t, uint64(400*4096), u.Free)
	assert.Equal(t, uint64(600*4096), u.Used)
	assert.Equal(t, uint64(2000), u.InodesTotal)
	assert.Equal(t, uint64(1500), u.InodesFree)
	assert.Equal(t, uint64(500), u.InodesUsed)
	assert.InDelta(t, 25.0, u.InodesUsedPercent, 0.001)
	assert.InDelta(t, 60.0, u.UsedPercent, 0.001)
}

func TestSunOSUsage_ZeroInodes(t *testing.T) {
	u := sunosUsage("/x", "nfs", 10, 5, 5, 512, 0, 0)
	assert.Equal(t, uint64(0), u.InodesUsed)
	assert.Zero(t, u.InodesUsedPercent)
}

// Free excludes root-reserved blocks (f_bavail) and UsedPercent is Used/(Used+Free), as in
// disk_unix.go on Linux and the BSDs.
func TestSunOSUsage_FreeIsAvailable(t *testing.T) {
	u := sunosUsage("/export", "ufs", 1000, 400, 300, 512, 0, 0)
	assert.Equal(t, uint64(1000*512), u.Total)
	assert.Equal(t, uint64(300*512), u.Free)
	assert.Equal(t, uint64(600*512), u.Used)
	assert.InDelta(t, 600.0/900.0*100.0, u.UsedPercent, 0.001)
}

// statvfs keeps f_bfree <= f_blocks, but a racing read must not wrap Used.
func TestSunOSUsage_FreeAboveBlocks(t *testing.T) {
	u := sunosUsage("/x", "zfs", 10, 12, 12, 512, 0, 0)
	assert.Equal(t, uint64(0), u.Used)
	assert.Zero(t, u.UsedPercent)
}

func TestSunOSUsage_Empty(t *testing.T) {
	u := sunosUsage("/x", "lofs", 0, 0, 0, 512, 0, 0)
	assert.Zero(t, u.UsedPercent)
}

func TestSunOSUsage_FreeInodesAboveTotal(t *testing.T) {
	u := sunosUsage("/x", "zfs", 10, 5, 5, 512, 5, 10)
	assert.Equal(t, uint64(0), u.InodesUsed)
	assert.Zero(t, u.InodesUsedPercent)
}
