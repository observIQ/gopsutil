// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package mem

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const validFile = `swapfile                  dev  swaplo blocks   free
/dev/zvol/dsk/rpool/swap 256,1      16 1058800 1058800
/dev/dsk/c0t0d0s1   136,1      16 1638608 1600528`

const invalidFile = `swapfile                  dev  swaplo INVALID   free
/dev/zvol/dsk/rpool/swap 256,1      16 1058800 1058800
/dev/dsk/c0t0d0s1   136,1      16 1638608 1600528`

func TestParseSwapsCommandOutput_Valid(t *testing.T) {
	stats, err := parseSwapsCommandOutput(validFile)
	require.NoError(t, err)

	assert.Equal(t, SwapDevice{
		Name:      "/dev/zvol/dsk/rpool/swap",
		UsedBytes: 0,
		FreeBytes: 1058800 * 512,
	}, *stats[0])

	assert.Equal(t, SwapDevice{
		Name:      "/dev/dsk/c0t0d0s1",
		UsedBytes: 38080 * 512,
		FreeBytes: 1600528 * 512,
	}, *stats[1])
}

func TestParseSwapsCommandOutput_Invalid(t *testing.T) {
	_, err := parseSwapsCommandOutput(invalidFile)
	assert.Error(t, err)
}

func TestParseSwapsCommandOutput_Empty(t *testing.T) {
	_, err := parseSwapsCommandOutput("")
	assert.Error(t, err)
}

// VirtualMemory reports the swap(8) -l device totals, as SwapMemory does.
func TestVirtualMemorySwapTotals(t *testing.T) {
	v, err := VirtualMemory()
	require.NoError(t, err)
	devices, err := SwapDevices()
	require.NoError(t, err)
	total, _ := sunosSwapTotals(devices)
	assert.Equal(t, total, v.SwapTotal)
	assert.LessOrEqual(t, v.SwapFree, v.SwapTotal)
	if total > 0 {
		assert.Positive(t, v.SwapFree)
	}
}

// In a non-global zone, VirtualMemory never reports more memory than the zone can see: an
// uncapped zone gets its physical memory, and a capped one its cap. The global zone reports
// prtconf's memory size, which can be a little above sysconf(_SC_PHYS_PAGES).
func TestVirtualMemoryTotalWithinPhysicalMemory(t *testing.T) {
	m := sunosMemorySource()
	zone, err := m.zoneName(context.Background())
	require.NoError(t, err)
	if zone == "global" {
		t.Skip("the global zone reports prtconf's memory size")
	}
	v, err := VirtualMemory()
	require.NoError(t, err)
	physMem, err := m.physicalMemory()
	require.NoError(t, err)
	assert.Positive(t, v.Total)
	assert.LessOrEqual(t, v.Total, physMem)
}

// Every zone reports what is available to it, and Used is the rest of Total.
func TestVirtualMemoryAvailable(t *testing.T) {
	v, err := VirtualMemory()
	require.NoError(t, err)
	assert.Positive(t, v.Available)
	assert.LessOrEqual(t, v.Available, v.Total)
	assert.Equal(t, v.Available, v.Free)
	assert.Equal(t, v.Total, v.Used+v.Available)
	assert.InDelta(t, float64(v.Used)/float64(v.Total)*100, v.UsedPercent, 0.0001)
}
