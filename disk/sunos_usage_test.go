// SPDX-License-Identifier: BSD-3-Clause
package disk

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// statvfs inode counts are real on illumos (ZFS reports allocated plus available objects).
func TestSunOSUsage(t *testing.T) {
	u := sunosUsage("/", "zfs", 1000, 400, 4096, 2000, 1500)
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
	u := sunosUsage("/x", "nfs", 10, 5, 512, 0, 0)
	assert.Equal(t, uint64(0), u.InodesUsed)
	assert.Zero(t, u.InodesUsedPercent)
}
