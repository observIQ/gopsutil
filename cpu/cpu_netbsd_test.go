// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package cpu

import (
	"testing"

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
