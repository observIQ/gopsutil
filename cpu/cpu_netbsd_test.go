// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package cpu

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func fakeSysctls(t *testing.T, strs map[string]string, u64s map[string]uint64) {
	t.Helper()
	oldStr, oldU32, oldU64 := sysctlString, sysctlUint32, sysctlUint64
	t.Cleanup(func() { sysctlString, sysctlUint32, sysctlUint64 = oldStr, oldU32, oldU64 })
	sysctlString = func(name string) (string, error) {
		if v, ok := strs[name]; ok {
			return v, nil
		}
		return "", unix.ENOENT
	}
	sysctlUint32 = func(name string) (uint32, error) {
		if name == "hw.ncpuonline" {
			return 4, nil
		}
		return 0, unix.ENOENT
	}
	sysctlUint64 = func(name string, _ ...int) (uint64, error) {
		if v, ok := u64s[name]; ok {
			return v, nil
		}
		return 0, unix.ENOENT
	}
}

func TestInfoSources(t *testing.T) {
	for _, tc := range []struct {
		name      string
		strs      map[string]string
		u64s      map[string]uint64
		wantModel string
		wantMhz   float64
	}{
		{
			// A GCP VM: no DMI processor version, and DMI reports a nominal 2000 MHz.
			name: "x86 VM",
			strs: map[string]string{
				"machdep.cpu_brand":               "Intel(R) Xeon(R) CPU @ 2.80GHz",
				"machdep.dmi.processor-frequency": "2000 MHz",
				"hw.model":                        "Intel 686-class",
			},
			u64s:      map[string]uint64{"machdep.tsc_freq": 2857538040},
			wantModel: "Intel(R) Xeon(R) CPU @ 2.80GHz",
			wantMhz:   2857.53804,
		},
		{
			name: "DMI only",
			strs: map[string]string{
				"machdep.dmi.processor-version":   "Example CPU v2",
				"machdep.dmi.processor-frequency": "1500 MHz",
			},
			wantModel: "Example CPU v2",
			wantMhz:   1500,
		},
		{
			name:      "hw.model only",
			strs:      map[string]string{"hw.model": "ARM Cortex-A72 r0p3"},
			wantModel: "ARM Cortex-A72 r0p3",
		},
		{
			name: "nothing",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeSysctls(t, tc.strs, tc.u64s)
			got, err := Info()
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, tc.wantModel, got[0].ModelName)
			assert.InDelta(t, tc.wantMhz, got[0].Mhz, 0.001)
			assert.Equal(t, int32(4), got[0].Cores)
		})
	}
}

func TestInfoHost(t *testing.T) {
	got, err := Info()
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.NotEmpty(t, got[0].ModelName)
	assert.Positive(t, got[0].Mhz)
	assert.Positive(t, got[0].Cores)
}

func TestTimesSeconds(t *testing.T) {
	oldCp, oldU32, oldClk := cpTime, sysctlUint32, ClocksPerSec
	t.Cleanup(func() { cpTime, sysctlUint32, ClocksPerSec = oldCp, oldU32, oldClk })
	ClocksPerSec = 100
	sysctlUint32 = func(name string) (uint32, error) {
		if name == "hw.ncpu" {
			return 2, nil
		}
		return 0, unix.ENOENT
	}
	cpTime = func(mib []int32) ([]byte, uint64, error) {
		// kern.cp_time order: user, nice, sys, intr, idle (ticks).
		ticks := cpuTimes{User: 250, Nice: 50, Sys: 125, Intr: 10, Idle: 1000}
		if len(mib) == 3 && mib[2] == 1 {
			ticks.User = 350
		}
		b := unsafe.Slice((*byte)(unsafe.Pointer(&ticks)), unsafe.Sizeof(ticks))
		return append([]byte(nil), b...), uint64(len(b)), nil
	}

	total, err := Times(false)
	require.NoError(t, err)
	require.Len(t, total, 1)
	assert.Equal(t, TimesStat{CPU: "cpu-total", User: 2.5, Nice: 0.5, System: 1.25, Irq: 0.1, Idle: 10}, total[0])

	per, err := Times(true)
	require.NoError(t, err)
	require.Len(t, per, 2)
	assert.Equal(t, TimesStat{CPU: "cpu0", User: 2.5, Nice: 0.5, System: 1.25, Irq: 0.1, Idle: 10}, per[0])
	assert.Equal(t, TimesStat{CPU: "cpu1", User: 3.5, Nice: 0.5, System: 1.25, Irq: 0.1, Idle: 10}, per[1])
}
