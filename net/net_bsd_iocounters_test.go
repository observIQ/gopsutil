// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || netbsd

package net

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// IOCounters must not need the netstat command, and must report each
// interface under its full name: netstat truncates long names on NetBSD and
// marks down interfaces with a "*" on OpenBSD.
func TestIOCountersWithoutNetstat(t *testing.T) {
	t.Setenv("PATH", "")

	all, err := IOCounters(true)
	require.NoError(t, err)

	ifaces, err := net.Interfaces()
	require.NoError(t, err)
	names := make(map[string]bool, len(ifaces))
	for _, i := range ifaces {
		names[i.Name] = true
	}
	require.NotEmpty(t, all)
	for _, c := range all {
		assert.True(t, names[c.Name], "IOCounters reports %q, which is not an interface", c.Name)
	}
	assert.Len(t, all, len(ifaces))
}

func TestIOCountersTrackLoopback(t *testing.T) {
	lo := func() IOCountersStat {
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

	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { pc.Close() })

	before := lo()
	const n, size = 20, 100
	for i := 0; i < n; i++ {
		_, err := pc.WriteTo(make([]byte, size), pc.LocalAddr())
		require.NoError(t, err)
	}
	after := lo()

	assert.GreaterOrEqual(t, after.PacketsSent-before.PacketsSent, uint64(n))
	assert.GreaterOrEqual(t, after.PacketsRecv-before.PacketsRecv, uint64(n))
	assert.GreaterOrEqual(t, after.BytesSent-before.BytesSent, uint64(n*size))
	assert.GreaterOrEqual(t, after.BytesRecv-before.BytesRecv, uint64(n*size))
}
