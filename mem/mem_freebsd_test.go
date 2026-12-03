// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package mem

import (
	"fmt"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeFreeBSDSysctls replaces sysctlUint and sysctlRaw with fixed values for
// the duration of the test. swapDevs are the vm.swap_info entries.
func fakeFreeBSDSysctls(t *testing.T, values map[string]uint64, swapDevs []xswdev) {
	t.Helper()
	origUint, origRaw := sysctlUint, sysctlRaw
	t.Cleanup(func() { sysctlUint, sysctlRaw = origUint, origRaw })

	values["vm.nswapdev"] = uint64(len(swapDevs))
	sysctlUint = func(name string) (uint64, error) {
		v, ok := values[name]
		if !ok {
			return 0, fmt.Errorf("no such sysctl %q", name)
		}
		return v, nil
	}
	sysctlRaw = func(name string, args ...int) ([]byte, error) {
		if name != "vm.swap_info" || len(args) != 1 || args[0] >= len(swapDevs) {
			return nil, fmt.Errorf("no such sysctl %q %v", name, args)
		}
		x := swapDevs[args[0]]
		return unsafe.Slice((*byte)(unsafe.Pointer(&x)), unsafe.Sizeof(x)), nil
	}
}

func freeBSDSysctls() map[string]uint64 {
	return map[string]uint64{
		"vm.stats.vm.v_page_size":      4096,
		"hw.physmem":                   8 << 30,
		"vm.stats.vm.v_free_count":     100,
		"vm.stats.vm.v_active_count":   200,
		"vm.stats.vm.v_inactive_count": 300,
		"vfs.bufspace":                 0,
		"vm.stats.vm.v_wire_count":     400,
		"kern.osreldate":               1501000,
		"vm.stats.vm.v_laundry_count":  0,
		"vm.stats.vm.v_swappgsin":      10,
		"vm.stats.vm.v_swappgsout":     20,
		"vm.stats.vm.v_vnodepgsin":     30,
		"vm.stats.vm.v_vnodepgsout":    40,
		"vm.stats.vm.v_vm_faults":      12345,
		"vm.stats.vm.v_io_faults":      45,
	}
}

func TestSwapMemoryFreeBSD(t *testing.T) {
	fakeFreeBSDSysctls(t, freeBSDSysctls(), []xswdev{
		{Version: XSWDEV_VERSION, NBlks: 600, Used: 200},
		{Version: XSWDEV_VERSION, NBlks: 400, Used: 50},
	})

	s, err := SwapMemory()
	require.NoError(t, err)
	assert.Equal(t, &SwapMemoryStat{
		Total:       4096000,
		Used:        1024000,
		Free:        3072000,
		UsedPercent: 25,
		Sin:         10 * 4096,
		Sout:        20 * 4096,
		PgIn:        30 * 4096,
		PgOut:       40 * 4096,
		PgFault:     12345,
		PgMajFault:  45,
	}, s)
}

// With no swap configured, SwapMemory still reports the paging counters
// instead of failing.
func TestSwapMemoryFreeBSDNoSwap(t *testing.T) {
	fakeFreeBSDSysctls(t, freeBSDSysctls(), nil)

	s, err := SwapMemory()
	require.NoError(t, err)
	assert.Equal(t, &SwapMemoryStat{
		Sin:        10 * 4096,
		Sout:       20 * 4096,
		PgIn:       30 * 4096,
		PgOut:      40 * 4096,
		PgFault:    12345,
		PgMajFault: 45,
	}, s)
}

func TestVirtualMemoryFreeBSDSwap(t *testing.T) {
	fakeFreeBSDSysctls(t, freeBSDSysctls(), []xswdev{{Version: XSWDEV_VERSION, NBlks: 1000, Used: 250}})

	v, err := VirtualMemory()
	require.NoError(t, err)
	assert.Equal(t, uint64(4096000), v.SwapTotal)
	assert.Equal(t, uint64(3072000), v.SwapFree)
}
