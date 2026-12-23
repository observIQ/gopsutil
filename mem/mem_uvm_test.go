// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || netbsd

package mem

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestUVMSwapMemoryStat(t *testing.T) {
	u := uvmSwap{pageSize: 4096, swPages: 1000, swInUse: 250, pgSwapIn: 10, pgSwapOut: 20, faults: 12345, majFaults: 15}
	assert.Equal(t, &SwapMemoryStat{
		Total:       4096000,
		Used:        1024000,
		Free:        3072000,
		UsedPercent: 25,
		Sin:         40960,
		Sout:        81920,
		PgFault:     12345,
		PgMajFault:  15,
	}, u.swapMemoryStat())
}

func TestUVMSwapMemoryStatNoSwap(t *testing.T) {
	u := uvmSwap{pageSize: 4096, pgSwapIn: 1, faults: 7}
	assert.Equal(t, &SwapMemoryStat{Sin: 4096, PgFault: 7}, u.swapMemoryStat())
}

func TestUVMApplyTo(t *testing.T) {
	vm := &VirtualMemoryStat{Total: 1}
	uvmSwap{pageSize: 4096, swPages: 1000, swInUse: 250, swOnly: 200}.applyTo(vm)
	assert.Equal(t, &VirtualMemoryStat{Total: 1, SwapTotal: 4096000, SwapFree: 3072000, SwapCached: 204800}, vm)
}

// swpgonly is updated without the lock that guards swpginuse, so a read can
// briefly see it above swpginuse. SwapCached must not wrap around.
func TestUVMApplyToSwapOnlyAboveInUse(t *testing.T) {
	vm := &VirtualMemoryStat{}
	uvmSwap{pageSize: 4096, swPages: 1000, swInUse: 250, swOnly: 251}.applyTo(vm)
	assert.Equal(t, &VirtualMemoryStat{SwapTotal: 4096000, SwapFree: 3072000}, vm)
}

func TestUVMSwapFromUvmexp(t *testing.T) {
	u := &unix.Uvmexp{Pagesize: 4096, Swpages: 1000, Swpginuse: 250, Swpgonly: 200, Pageins: 10, Pgswapout: 20, Faults: 12345, Fltget: 5}
	assert.Equal(t, uvmSwap{pageSize: 4096, swPages: 1000, swInUse: 250, swOnly: 200, pgSwapIn: 10, pgSwapOut: 20, faults: 12345, majFaults: 15},
		uvmSwapFromUvmexp(u))
}
