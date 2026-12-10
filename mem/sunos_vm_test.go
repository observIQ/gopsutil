// SPDX-License-Identifier: BSD-3-Clause
package mem

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const sunosKstatVM = "cpu:0:vm:as_fault\t63265\ncpu:0:vm:class\tmisc\ncpu:0:vm:maj_fault\t3\n" +
	"cpu:0:vm:pgpgin\t48\ncpu:0:vm:pgpgout\t2\ncpu:0:vm:pgswapin\t5\ncpu:0:vm:pgswapout\t7\n" +
	"cpu:0:vm:crtime\t23.955961358\n" +
	"cpu:1:vm:as_fault\t100\ncpu:1:vm:maj_fault\t1\ncpu:1:vm:pgpgin\t2\ncpu:1:vm:pgpgout\t3\n" +
	"cpu:1:vm:pgswapin\t1\ncpu:1:vm:pgswapout\t1\n"

func TestParseSunOSKstatVM(t *testing.T) {
	s, err := parseSunOSKstatVM(sunosKstatVM)
	require.NoError(t, err)
	assert.Equal(t, uint64(6), s.Sin)
	assert.Equal(t, uint64(8), s.Sout)
	assert.Equal(t, uint64(50), s.PgIn)
	assert.Equal(t, uint64(5), s.PgOut)
	assert.Equal(t, uint64(63365), s.PgFault)
	assert.Equal(t, uint64(4), s.PgMajFault)
}

func TestParseSunOSKstatVM_Empty(t *testing.T) {
	_, err := parseSunOSKstatVM("")
	assert.Error(t, err)
}

func TestSunOSSwapTotals(t *testing.T) {
	total, free := sunosSwapTotals([]*SwapDevice{{UsedBytes: 100, FreeBytes: 900}, {UsedBytes: 0, FreeBytes: 1000}})
	assert.Equal(t, uint64(2000), total)
	assert.Equal(t, uint64(1900), free)
}

func TestSunOSNoSwapDevices(t *testing.T) {
	assert.True(t, sunosNoSwapDevices("No swap devices configured\n"))
	assert.False(t, sunosNoSwapDevices("swapfile             dev    swaplo   blocks     free\n"))
}
