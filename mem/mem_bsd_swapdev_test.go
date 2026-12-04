// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || netbsd || dragonfly || openbsd

package mem

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSwapDevicesWithoutSwapctl runs SwapDevices with nothing in PATH, so it
// fails while SwapDevices needs the swapctl command. The devices must add up
// to SwapMemory's total, give or take two pages per device: uvm keeps the
// first page of each device out of its swap total, and drops a partial last
// page when the device size is not a whole number of pages, while swapctl
// reports the whole device.
func TestSwapDevicesWithoutSwapctl(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	devs, err := SwapDevices()
	require.NoError(t, err)
	sw, err := SwapMemory()
	require.NoError(t, err)

	var total uint64
	for _, d := range devs {
		assert.True(t, strings.HasPrefix(d.Name, "/"), "device name %q", d.Name)
		total += d.UsedBytes + d.FreeBytes
	}
	slack := 2 * uint64(len(devs)) * uint64(os.Getpagesize())
	assert.GreaterOrEqual(t, total, sw.Total)
	assert.LessOrEqual(t, total, sw.Total+slack)
}
