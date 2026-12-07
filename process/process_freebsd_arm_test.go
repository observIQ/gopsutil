// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && arm

package process

import (
	"encoding/binary"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The sizes and offsets below are those of the C structs on FreeBSD 15.1/armv7,
// from clang -fdump-record-layouts. The ARM EABI aligns 64-bit fields to 8
// bytes and long is 4 bytes. parseKinfoProc decodes the kernel's bytes with
// binary.Read, which ignores Go alignment, so the Go structs must spell out
// every C padding byte.
// A size mismatch fails to compile (and so fails go vet), not only at run time.
var (
	_ [0]struct{} = [unsafe.Sizeof(KinfoProc{}) - 0x330]struct{}{}
	_ [0]struct{} = [0x330 - unsafe.Sizeof(KinfoProc{})]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(Timeval{}) - 16]struct{}{}
	_ [0]struct{} = [16 - unsafe.Sizeof(Timeval{})]struct{}{}
)

func TestStructSizesMatchC(t *testing.T) {
	assert.Equal(t, 816, sizeOfKinfoProc)
	assert.Equal(t, 816, binary.Size(KinfoProc{}))
	assert.Equal(t, uintptr(816), unsafe.Sizeof(KinfoProc{}))
	assert.Equal(t, 1160, binary.Size(KinfoVmentry{}))
	assert.Equal(t, 1392, binary.Size(kinfoFile{}))
	assert.Equal(t, 88, binary.Size(Rusage{}))
	assert.Equal(t, 16, binary.Size(Timeval{}))
	assert.Equal(t, 16, binary.Size(Timespec{}))
	assert.Equal(t, 16, binary.Size(Rlimit{}))
}

func TestKinfoProcOffsetsMatchC(t *testing.T) {
	var k KinfoProc
	for _, c := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"ki_pid", unsafe.Offsetof(k.Pid), 40},
		{"ki_ppid", unsafe.Offsetof(k.Ppid), 44},
		{"ki_uid", unsafe.Offsetof(k.Uid), 136},
		{"ki_groups", unsafe.Offsetof(k.Groups), 160},
		{"ki_size", unsafe.Offsetof(k.Size), 224},
		{"ki_rssize", unsafe.Offsetof(k.Rssize), 228},
		{"ki_runtime", unsafe.Offsetof(k.Runtime), 272},
		{"ki_start", unsafe.Offsetof(k.Start), 280},
		{"ki_flag", unsafe.Offsetof(k.Flag), 312},
		{"ki_stat", unsafe.Offsetof(k.Stat), 324},
		{"ki_nice", unsafe.Offsetof(k.Nice), 325},
		{"ki_comm", unsafe.Offsetof(k.Comm), 383},
		{"ki_tdev", unsafe.Offsetof(k.Tdev), 496},
		{"ki_numthreads", unsafe.Offsetof(k.Numthreads), 532},
		{"ki_rusage", unsafe.Offsetof(k.Rusage), 544},
		{"ki_rusage_ch", unsafe.Offsetof(k.Rusage_ch), 632},
		{"ki_tdflags", unsafe.Offsetof(k.Tdflags), 812},
	} {
		assert.Equal(t, c.want, c.got, c.name)
	}
}

// The kernel's own record must decode to this process.
func TestGetKProcSelf(t *testing.T) {
	p := testGetProcess()
	k, err := p.getKProc()
	require.NoError(t, err)
	assert.Equal(t, p.Pid, k.Pid)
	assert.Equal(t, int32(816), k.Structsize)
	assert.Positive(t, k.Numthreads)
}
