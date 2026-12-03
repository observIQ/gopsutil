// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package mem

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDragonFlyVirtualMemory(t *testing.T) {
	v, err := VirtualMemory()
	require.NoError(t, err)
	physmem, err := unix.SysctlUint64("hw.physmem")
	require.NoError(t, err)
	assert.Equal(t, physmem, v.Total)
	assert.Positive(t, v.Free)
	assert.Positive(t, v.Active)
	assert.Positive(t, v.Wired)
	assert.Positive(t, v.Buffers)
	assert.Equal(t, v.Inactive+v.Cached+v.Free, v.Available)
}

// The swap totals must match vm.swap_size (pages), which leaves out a few
// header pages per device, so allow up to 128 pages per device.
func TestDragonFlySwapMemory(t *testing.T) {
	s, err := SwapMemory()
	require.NoError(t, err)
	pages, err := unix.SysctlUint32("vm.swap_size")
	require.NoError(t, err)
	free, err := unix.SysctlUint32("vm.swap_free")
	require.NoError(t, err)
	devs, err := SwapDevices()
	require.NoError(t, err)

	pg := uint64(os.Getpagesize())
	slack := uint64(len(devs)) * 128 * pg
	assert.GreaterOrEqual(t, s.Total, uint64(pages)*pg)
	assert.LessOrEqual(t, s.Total, uint64(pages)*pg+slack)
	assert.InDelta(t, float64(uint64(free)*pg), float64(s.Free), float64(slack))
	assert.Positive(t, s.PgFault)
	assert.Positive(t, s.PgIn)

	v, err := VirtualMemory()
	require.NoError(t, err)
	assert.Equal(t, s.Total, v.SwapTotal)
}
