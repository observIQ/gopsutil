// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package mem

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
)

// binary.Read decodes packed, so the Go struct must spell out every byte of
// C padding as a field. Its packed size must equal the C sizeof.
func TestBcachestatsPackedSizeMatchesC(t *testing.T) {
	assert.Equal(t, sizeOfBcachestats, binary.Size(Bcachestats{}))
}
