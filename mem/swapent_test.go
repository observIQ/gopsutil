// SPDX-License-Identifier: BSD-3-Clause

package mem

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// netbsdSwapentRecord builds a struct swapent as NetBSD 11.1 amd64 lays it out:
// se_dev at 0, se_flags 8, se_nblks 12, se_inuse 16, se_priority 20,
// se_path 24, 1056 bytes in all.
func netbsdSwapentRecord(order binary.ByteOrder, size int, path string, nblks, inuse int32) []byte {
	b := make([]byte, size)
	order.PutUint64(b[0:], 0x1234)
	order.PutUint32(b[8:], 3)
	order.PutUint32(b[12:], uint32(nblks))
	order.PutUint32(b[16:], uint32(inuse))
	copy(b[24:], path)
	return b
}

func TestParseNetBSDSwapents(t *testing.T) {
	for _, size := range []int{1056, 1052} { // 1052 on 386, where int64 is 4-byte aligned
		order := binary.LittleEndian
		buf := append(netbsdSwapentRecord(order, size, "/dev/sd0b", 2097152, 2048),
			netbsdSwapentRecord(order, size, "/swapfile", 1024, 0)...)
		got, err := parseNetBSDSwapents(buf, order, size)
		require.NoError(t, err)
		// se_nblks and se_inuse count 512-byte blocks.
		assert.Equal(t, []*SwapDevice{
			{Name: "/dev/sd0b", UsedBytes: 2048 * 512, FreeBytes: (2097152 - 2048) * 512},
			{Name: "/swapfile", UsedBytes: 0, FreeBytes: 1024 * 512},
		}, got)
	}
}

func TestParseNetBSDSwapentsMalformed(t *testing.T) {
	order := binary.LittleEndian
	buf := netbsdSwapentRecord(order, 1056, "/dev/sd0b", 10, 2)
	_, err := parseNetBSDSwapents(buf[:1000], order, 1056)
	require.Error(t, err, "partial record")

	bad := netbsdSwapentRecord(order, 1056, "/dev/sd0b", 10, 20)
	_, err = parseNetBSDSwapents(bad, order, 1056)
	require.Error(t, err, "more in use than the device holds")
}
