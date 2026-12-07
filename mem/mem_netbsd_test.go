// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package mem

import (
	"encoding/binary"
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

// vm.bufmem is a C long: 4 bytes on 32-bit kernels (arm, i386), 8 on 64-bit.
func TestNetBSDDecodeSysctlUint(t *testing.T) {
	b4 := make([]byte, 4)
	binary.NativeEndian.PutUint32(b4, 7957504)
	v, err := decodeSysctlUint(b4)
	require.NoError(t, err)
	assert.Equal(t, uint64(7957504), v)

	b8 := make([]byte, 8)
	binary.NativeEndian.PutUint64(b8, 1<<40)
	v, err = decodeSysctlUint(b8)
	require.NoError(t, err)
	assert.Equal(t, uint64(1<<40), v)

	for _, n := range []int{0, 2, 6, 16} {
		_, err = decodeSysctlUint(make([]byte, n))
		require.Error(t, err, "length %d", n)
	}
}

func TestNetBSDBufmem(t *testing.T) {
	b, err := sysctlUint("vm.bufmem")
	require.NoError(t, err)
	assert.Positive(t, b)
	v, err := VirtualMemory()
	require.NoError(t, err)
	assert.Positive(t, v.Buffers)
}
