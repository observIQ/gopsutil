// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package mem

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// The counters are 32 bits wide. unix.Uvmexp has them signed, but they pass 2^31 on a busy host.
func TestUVMCountersAbove31Bits(t *testing.T) {
	u := uvmSwapFromUvmexp(&unix.Uvmexp{Pagesize: 4096, Faults: -1, Pageins: -2, Pgswapout: -3, Fltget: 1})
	assert.Equal(t, uvmSwap{pageSize: 4096, faults: 1<<32 - 1, pgSwapIn: 1<<32 - 2, pgSwapOut: 1<<32 - 3, majFaults: 1<<32 - 1}, u)
}
