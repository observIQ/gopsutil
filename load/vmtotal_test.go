// SPDX-License-Identifier: BSD-3-Clause

package load

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func vmtotalBuf(order binary.ByteOrder, l vmtotalLayout, rq, dw int64) []byte {
	b := make([]byte, l.size)
	put := func(off int, v int64) {
		if l.width == 8 {
			order.PutUint64(b[off:], uint64(v))
		} else {
			order.PutUint16(b[off:], uint16(v))
		}
	}
	put(l.rq, rq)
	put(l.rq+l.width, dw)
	put(l.rq+2*l.width, 9) // t_pw, not reported
	return b
}

func TestParseVmtotal(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, l := range []vmtotalLayout{freebsdVmtotal, uvmVmtotal, dragonflyVmtotal} {
			r, b, err := parseVmtotal(vmtotalBuf(order, l, 3, 2), order, l)
			require.NoError(t, err)
			assert.Equal(t, 3, r, "%+v", l)
			assert.Equal(t, 2, b, "%+v", l)
		}
	}
}

func TestParseVmtotalMalformed(t *testing.T) {
	order := binary.LittleEndian
	_, _, err := parseVmtotal(make([]byte, 40), order, uvmVmtotal)
	require.Error(t, err, "short buffer")

	for _, l := range []vmtotalLayout{uvmVmtotal, dragonflyVmtotal} {
		r, b, err := parseVmtotal(vmtotalBuf(order, l, -1, -4), order, l)
		require.NoError(t, err)
		assert.Zero(t, r, "a negative count is reported as 0")
		assert.Zero(t, b)
	}
}
