// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package cpu

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestTimesTotalIsSumOfPerCPU checks that cpu-total adds up the online CPUs, as
// it does on other platforms. OpenBSD's kern.cp_time is the per-CPU average, so
// a total read from it is 1/N of the sum. Needs two or more online CPUs.
func TestTimesTotalIsSumOfPerCPU(t *testing.T) {
	total, err := Times(false)
	require.NoError(t, err)
	require.Len(t, total, 1)
	perCPU, err := Times(true)
	require.NoError(t, err)
	if len(perCPU) < 2 {
		t.Skipf("needs 2 or more online CPUs, have %d", len(perCPU))
	}

	var sum float64
	for _, c := range perCPU {
		sum += c.User + c.Nice + c.System + c.Irq + c.Idle
	}
	got := total[0].User + total[0].Nice + total[0].System + total[0].Irq + total[0].Idle
	// The per-CPU read comes slightly later, so allow a small difference.
	assert.InEpsilon(t, sum, got, 0.05)
}
