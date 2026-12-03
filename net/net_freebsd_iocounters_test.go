// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package net

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func loopbackCounters(t *testing.T) IOCountersStat {
	t.Helper()
	all, err := IOCounters(true)
	require.NoError(t, err)
	for _, c := range all {
		if c.Name == "lo0" {
			return c
		}
	}
	t.Fatalf("no lo0 in %v", all)
	return IOCountersStat{}
}

func TestFreeBSDIOCountersTrackLoopback(t *testing.T) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { pc.Close() })

	before := loopbackCounters(t)
	const n, size = 20, 100
	for i := 0; i < n; i++ {
		_, err := pc.WriteTo(make([]byte, size), pc.LocalAddr())
		require.NoError(t, err)
	}
	after := loopbackCounters(t)

	assert.GreaterOrEqual(t, after.PacketsSent-before.PacketsSent, uint64(n))
	assert.GreaterOrEqual(t, after.PacketsRecv-before.PacketsRecv, uint64(n))
	assert.GreaterOrEqual(t, after.BytesSent-before.BytesSent, uint64(n*size))

	total, err := IOCounters(false)
	require.NoError(t, err)
	require.Len(t, total, 1)
	assert.GreaterOrEqual(t, total[0].BytesSent, after.BytesSent)
}
