// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package mem

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// File and executable pages are part of the active and inactive queues on
// NetBSD, so they are reported as Cached and counted once in Available.
func TestNetBSDVirtualMemoryFromUvmexp(t *testing.T) {
	u := &unix.Uvmexp{
		Pagesize:  4096,
		Npages:    1000,
		Free:      150,
		Active:    500,
		Inactive:  300,
		Wired:     50,
		Anonpages: 450,
		Filepages: 300,
		Execpages: 50,
	}
	assert.Equal(t, &VirtualMemoryStat{
		Total:       4096000,
		Available:   500 * 4096,
		Used:        500 * 4096,
		UsedPercent: 50,
		Free:        150 * 4096,
		Active:      500 * 4096,
		Inactive:    300 * 4096,
		Wired:       50 * 4096,
		Buffers:     8192,
		Cached:      350 * 4096,
	}, virtualMemoryFromUvmexp(u, 8192))
}

func TestNetBSDVirtualMemory(t *testing.T) {
	v, err := VirtualMemory()
	require.NoError(t, err)
	u, err := unix.SysctlUvmexp("vm.uvmexp2")
	require.NoError(t, err)
	p := uint64(u.Pagesize)
	assert.InDelta(t, float64(uint64(u.Filepages+u.Execpages)*p), float64(v.Cached), float64(64*p))
	assert.Equal(t, v.Free+v.Cached, v.Available)
}
