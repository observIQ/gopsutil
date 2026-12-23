// SPDX-License-Identifier: BSD-3-Clause

package nfs

import (
	"errors"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// TestStatsLive reads the host's own counters.
func TestStatsLive(t *testing.T) {
	s, err := Stats()
	if errors.Is(err, common.ErrNotImplementedError) {
		assert.NotContains(t, []string{"aix", "dragonfly", "freebsd", "illumos", "netbsd", "openbsd", "solaris"}, runtime.GOOS)
		t.Skip("not implemented")
	}
	if errors.Is(err, ErrNotAvailable) {
		t.Skip("NFS is not loaded")
	}
	require.NoError(t, err)
	t.Log(s)

	if client, err := ClientStats(); assert.NoError(t, err) {
		assert.GreaterOrEqual(t, client.Calls, s.NFSClientStats.Calls)
		assert.NotEmpty(t, client.Operations)
	}
	if server, err := ServerStats(); !errors.Is(err, ErrNotAvailable) && assert.NoError(t, err) {
		assert.NotEmpty(t, server.Operations)
	}
	if rpc, err := RPCClientStats(); assert.NoError(t, err) {
		assert.True(t, rpc.Has(StatFieldCalls))
	}
	if rpc, err := RPCServerStats(); !errors.Is(err, ErrNotAvailable) && assert.NoError(t, err) {
		assert.True(t, rpc.Has(StatFieldDupReqs))
	}
}

// The accessors return ErrNotAvailable for a part the kernel has no counters
// for, such as the server on a host with only the client loaded.
func TestAvailable(t *testing.T) {
	s := newStats()
	report(&s.NFSClientStats, StatFieldCalls, 0)
	s.NFSServerStats.Operations["read"] = 0

	_, err := available(&s.NFSClientStats)
	require.NoError(t, err)
	_, err = available(&s.NFSServerStats)
	require.NoError(t, err)
	_, err = available(&s.RPCClientStats)
	require.ErrorIs(t, err, ErrNotAvailable)
}
