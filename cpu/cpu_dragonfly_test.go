// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package cpu

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func uptime(t *testing.T) float64 {
	t.Helper()
	tv, err := unix.SysctlTimeval("kern.boottime")
	require.NoError(t, err)
	return time.Since(time.Unix(tv.Unix())).Seconds()
}

func busy(s TimesStat) float64 {
	return s.User + s.Nice + s.System + s.Irq + s.Idle
}

// Each CPU spends every second of uptime in some state, so the states add
// up to the uptime: per CPU, and times the CPU count for the total.
// kern.cp_time and kern.cp_times count microseconds.
func TestTimesAddUpToUptime(t *testing.T) {
	up := uptime(t)

	per, err := Times(true)
	require.NoError(t, err)
	require.NotEmpty(t, per)
	for _, c := range per {
		assert.InEpsilon(t, up, busy(c), 0.1, "%s: %+v, uptime %.0fs", c.CPU, c, up)
	}

	total, err := Times(false)
	require.NoError(t, err)
	require.Len(t, total, 1)
	assert.InEpsilon(t, up*float64(len(per)), busy(total[0]), 0.1, "total: %+v", total[0])
}

func TestDragonFlyInfo(t *testing.T) {
	info, err := Info()
	require.NoError(t, err)
	require.NotEmpty(t, info)
	assert.NotEmpty(t, info[0].ModelName)
	assert.Positive(t, info[0].Mhz)
	assert.Positive(t, info[0].Cores)
	assert.NotEmpty(t, info[0].Family)
	assert.NotEmpty(t, info[0].Model)
}

func TestCpuidFamilyModel(t *testing.T) {
	for _, tc := range []struct {
		id            uint32
		family, model string
	}{
		{0x50657, "6", "85"},   // Intel Xeon (Cascade Lake), from a GCP dmesg
		{0x906ea, "6", "158"},  // Intel Coffee Lake
		{0x830f10, "23", "49"}, // AMD EPYC Rome: extended family
		{0x6fb, "6", "15"},     // Intel Core 2
	} {
		family, model := cpuidFamilyModel(tc.id)
		assert.Equal(t, tc.family, family, "%#x", tc.id)
		assert.Equal(t, tc.model, model, "%#x", tc.id)
	}
}
