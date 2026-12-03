// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package load

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestDragonFlyAvg(t *testing.T) {
	avg, err := Avg()
	require.NoError(t, err)
	for _, v := range []float64{avg.Load1, avg.Load5, avg.Load15} {
		assert.False(t, math.IsNaN(v), "%+v", avg)
		assert.GreaterOrEqual(t, v, 0.0, "%+v", avg)
	}
}

// ProcsCreated counts fork, vfork and rfork, as on FreeBSD, and only grows.
func TestDragonFlyProcsCreated(t *testing.T) {
	before := 0
	for _, name := range []string{"vm.stats.vm.v_forks", "vm.stats.vm.v_vforks", "vm.stats.vm.v_rforks"} {
		v, err := unix.SysctlUint32(name)
		require.NoError(t, err)
		before += int(v)
	}
	m, err := Misc()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, m.ProcsCreated, before)
	assert.Less(t, m.ProcsCreated, before+1000)
}
