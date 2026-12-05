// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && arm

package process

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// See disk/disk_openbsd_arm_test.go: these are the OpenBSD/armv7 C struct sizes,
// and a mismatch fails to compile.
var (
	_ [0]struct{} = [unsafe.Sizeof(KinfoProc{}) - 0x288]struct{}{}
	_ [0]struct{} = [0x288 - unsafe.Sizeof(KinfoProc{})]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(KinfoVmentry{}) - 0x40]struct{}{}
	_ [0]struct{} = [0x40 - unsafe.Sizeof(KinfoVmentry{})]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(Timeval{}) - 16]struct{}{}
	_ [0]struct{} = [16 - unsafe.Sizeof(Timeval{})]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(Timespec{}) - 16]struct{}{}
	_ [0]struct{} = [16 - unsafe.Sizeof(Timespec{})]struct{}{}
)

func TestStructSizesMatchC(t *testing.T) {
	assert.Equal(t, uintptr(0x288), unsafe.Sizeof(KinfoProc{}))
	assert.Equal(t, uintptr(0x40), unsafe.Sizeof(KinfoVmentry{}))
	assert.Equal(t, uintptr(16), unsafe.Sizeof(Timeval{}))
	assert.Equal(t, uintptr(16), unsafe.Sizeof(Timespec{}))
}
