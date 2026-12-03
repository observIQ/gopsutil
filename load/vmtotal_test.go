// SPDX-License-Identifier: BSD-3-Clause

package load

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func vmtotalBuf(order binary.ByteOrder, size, rqOffset int, rq, dw int16) []byte {
	b := make([]byte, size)
	order.PutUint16(b[rqOffset:], uint16(rq))
	order.PutUint16(b[rqOffset+2:], uint16(dw))
	order.PutUint16(b[rqOffset+4:], 9) // t_pw, not reported
	return b
}

func TestParseVmtotal(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for _, layout := range []struct{ size, rq int }{
			{sizeOfFreeBSDVmtotal, freebsdVmtotalRq},
			{sizeOfVmtotal, vmtotalRq},
		} {
			r, b, err := parseVmtotal(vmtotalBuf(order, layout.size, layout.rq, 3, 2), order, layout.rq, layout.size)
			require.NoError(t, err)
			assert.Equal(t, 3, r)
			assert.Equal(t, 2, b)
		}
	}
}

func TestParseVmtotalMalformed(t *testing.T) {
	order := binary.LittleEndian
	_, _, err := parseVmtotal(make([]byte, 40), order, vmtotalRq, sizeOfVmtotal)
	require.Error(t, err, "short buffer")

	r, b, err := parseVmtotal(vmtotalBuf(order, sizeOfVmtotal, vmtotalRq, -1, -4), order, vmtotalRq, sizeOfVmtotal)
	require.NoError(t, err)
	assert.Zero(t, r, "a negative count is reported as 0")
	assert.Zero(t, b)
}
