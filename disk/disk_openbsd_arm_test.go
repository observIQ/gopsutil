// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && arm

package disk

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
)

// The sizes below are those of the C structs on OpenBSD/armv7, where the ARM EABI
// aligns 64-bit fields to 8 bytes. binary.Read decodes the kernel's bytes into
// these Go structs, so a size mismatch misreads every field after the first gap.
// The array lengths make a mismatch fail to compile (and so fail go vet), not
// only fail at run time.
var (
	_ [0]struct{} = [unsafe.Sizeof(Diskstats{}) - 0x70]struct{}{}
	_ [0]struct{} = [0x70 - unsafe.Sizeof(Diskstats{})]struct{}{}
)

func TestStructSizesMatchC(t *testing.T) {
	assert.Equal(t, uintptr(0x70), unsafe.Sizeof(Diskstats{}))
	assert.Equal(t, uintptr(16), unsafe.Sizeof(Timeval{}))
}
