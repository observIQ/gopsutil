// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package net

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDragonFlyIOCounters runs with nothing in PATH, so it fails while
// IOCounters needs netstat.
func TestDragonFlyIOCounters(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	io, err := IOCounters(true)
	require.NoError(t, err)
	names := map[string]IOCountersStat{}
	for _, c := range io {
		names[c.Name] = c
	}
	require.Contains(t, names, "lo0", "%+v", io)
	var recv uint64
	for _, c := range io {
		recv += c.BytesRecv
	}
	assert.Positive(t, recv, "%+v", io)

	all, err := IOCounters(false)
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, "all", all[0].Name)
}
