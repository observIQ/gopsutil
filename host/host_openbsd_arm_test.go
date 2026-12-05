// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && arm

package host

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// See disk/disk_openbsd_arm_test.go: these are the OpenBSD/armv7 C struct sizes,
// and a mismatch fails to compile.
var (
	_ [0]struct{} = [unsafe.Sizeof(Timeval{}) - 16]struct{}{}
	_ [0]struct{} = [16 - unsafe.Sizeof(Timeval{})]struct{}{}
	_ [0]struct{} = [unsafe.Sizeof(Utmp{}) - 0x130]struct{}{}
	_ [0]struct{} = [0x130 - unsafe.Sizeof(Utmp{})]struct{}{}
)

func TestStructSizesMatchC(t *testing.T) {
	assert.Equal(t, uintptr(16), unsafe.Sizeof(Timeval{}))
	assert.Equal(t, uintptr(0x130), unsafe.Sizeof(Utmp{}))
}
