// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd || netbsd || dragonfly || (openbsd && !ppc64)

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
// to SwapMemory's total, give or take a page per device: NetBSD's uvm keeps
// the first page of each device out of its swap total, while swapctl reports
// the whole device.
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
	slack := uint64(len(devs)) * uint64(os.Getpagesize())
	assert.GreaterOrEqual(t, total, sw.Total)
	assert.LessOrEqual(t, total, sw.Total+slack)
}
