// SPDX-License-Identifier: BSD-3-Clause

package load

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// forkstatBytes lays out OpenBSD's struct forkstat: four 32-bit counters
// (fork, vfork, tfork, kernel thread) and four 32-bit page sizes.
func forkstatBytes(order binary.ByteOrder, fields ...uint32) []byte {
	b := make([]byte, 4*8)
	for i, f := range fields {
		order.PutUint32(b[4*i:], f)
	}
	return b
}

func TestParseForkstat(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(order.String(), func(t *testing.T) {
			// Counters seen on an OpenBSD 7.9 smoke host: 857 forks and 29 vforks.
			// tfork and kernel thread counts are not processes, so they are left out.
			got, err := parseForkstat(forkstatBytes(order, 857, 29, 412, 15, 9000, 300, 120, 40), order)
			require.NoError(t, err)
			assert.Equal(t, 857+29, got)
		})
	}
}

func TestParseForkstatShort(t *testing.T) {
	_, err := parseForkstat(make([]byte, 7), binary.LittleEndian)
	require.Error(t, err)
}
