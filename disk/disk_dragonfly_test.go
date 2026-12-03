// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package disk

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDragonFlyPartitions(t *testing.T) {
	parts, err := Partitions(false)
	require.NoError(t, err)
	var root *PartitionStat
	for i := range parts {
		if parts[i].Mountpoint == "/" {
			root = &parts[i]
		}
	}
	require.NotNil(t, root, "%+v", parts)
	assert.NotEmpty(t, root.Device)
	assert.NotEmpty(t, root.Fstype)
	assert.Contains(t, root.Opts, "rw")
}

func TestDragonFlyUsage(t *testing.T) {
	u, err := Usage("/")
	require.NoError(t, err)
	assert.NotEmpty(t, u.Fstype)
	assert.Positive(t, u.Total)
	assert.Positive(t, u.Used)
	assert.Positive(t, u.InodesTotal)
}

func TestDragonFlyIOCounters(t *testing.T) {
	io, err := IOCounters()
	require.NoError(t, err)
	require.NotEmpty(t, io)
	var reads uint64
	for name, c := range io {
		assert.Equal(t, name, c.Name)
		reads += c.ReadCount
	}
	assert.Positive(t, reads, "%+v", io)
}
