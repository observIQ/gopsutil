// SPDX-License-Identifier: BSD-3-Clause
package cpu

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func TestParseDmesgBoot(t *testing.T) {
	if runtime.GOOS != "freebsd" {
		t.SkipNow()
	}

	cpuTests := []struct {
		file   string
		cpuNum int
		cores  int32
	}{
		{"1cpu_2core.txt", 1, 2},
		{"1cpu_4core.txt", 1, 4},
		{"2cpu_4core.txt", 2, 4},
	}
	for _, tt := range cpuTests {
		v, num, err := parseDmesgBoot(filepath.Join("testdata", "freebsd", tt.file))
		require.NoErrorf(t, err, "parseDmesgBoot failed(%s), %v", tt.file, err)
		assert.Equalf(t, num, tt.cpuNum, "parseDmesgBoot wrong length(%s), %v", tt.file, err)
		assert.Equalf(t, v.Cores, tt.cores, "parseDmesgBoot wrong core(%s), %v", tt.file, err)
		assert.Truef(t, common.StringsContains(v.Flags, "fpu"), "parseDmesgBoot fail to parse features(%s), %v", tt.file, err)
	}
}

// HardenedBSD writes dmesg.boot with mode 0600.
func TestParseDmesgBootUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read every file")
	}
	file := filepath.Join(t.TempDir(), "dmesg.boot")
	require.NoError(t, os.WriteFile(file, []byte("FreeBSD/SMP: 2 package(s) x 4 core(s)\n"), 0o000))
	v, num, err := parseDmesgBoot(file)
	require.NoError(t, err)
	assert.Equal(t, InfoStat{}, v)
	assert.Equal(t, 1, num)
}

func TestParseDmesgBootMissing(t *testing.T) {
	_, _, err := parseDmesgBoot(filepath.Join(t.TempDir(), "dmesg.boot"))
	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestCPUMhz(t *testing.T) {
	errOther := errors.New("sysctl failed")
	tests := []struct {
		name    string
		values  map[string]uint32
		errs    map[string]error
		want    float64
		wantErr error
	}{
		{
			name:   "hw.clockrate present",
			values: map[string]uint32{"hw.clockrate": 2200, "dev.cpu.0.freq": 1800},
			want:   2200,
		},
		{
			name:   "no hw.clockrate, cpufreq attached",
			values: map[string]uint32{"dev.cpu.0.freq": 1800},
			want:   1800,
		},
		{
			name: "no frequency source at all",
			want: 0,
		},
		{
			name:   "hw.clockrate is zero, cpufreq attached",
			values: map[string]uint32{"hw.clockrate": 0, "dev.cpu.0.freq": 1800},
			want:   1800,
		},
		{
			name:   "hw.clockrate and dev.cpu.0.freq are zero",
			values: map[string]uint32{"hw.clockrate": 0, "dev.cpu.0.freq": 0},
			want:   0,
		},
		{
			name:    "hw.clockrate fails for another reason",
			errs:    map[string]error{"hw.clockrate": errOther},
			wantErr: errOther,
		},
		{
			name:    "dev.cpu.0.freq fails for another reason",
			errs:    map[string]error{"dev.cpu.0.freq": errOther},
			wantErr: errOther,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sysctl := func(name string) (uint32, error) {
				if err, ok := tt.errs[name]; ok {
					return 0, err
				}
				if v, ok := tt.values[name]; ok {
					return v, nil
				}
				return 0, unix.ENOENT
			}
			got, err := cpuMhz(sysctl)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.InDelta(t, tt.want, got, 0)
		})
	}
}
