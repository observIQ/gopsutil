// SPDX-License-Identifier: BSD-3-Clause

package mem

import (
	"encoding/binary"
	"os"
	"path/filepath"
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

// The fixture is swapctl(2) SWAP_STATS from OpenBSD 8.0 (amd64) with one 1 GiB
// swap partition. swapctl -l showed 2097152 512-blocks, 0 used. OpenBSD's
// struct swapent is 1044 bytes on every arch: se_dev (int32) at 0, se_flags 4,
// se_nblks 8, se_inuse 12, se_priority 16, se_path 20.
func TestParseOpenBSDSwapents(t *testing.T) {
	buf, err := os.ReadFile(filepath.Join("testdata", "openbsd", "8.0-amd64", "swapent"))
	require.NoError(t, err)
	got, err := parseOpenBSDSwapents(buf, binary.LittleEndian)
	require.NoError(t, err)
	assert.Equal(t, []*SwapDevice{{Name: "/dev/sd0b", UsedBytes: 0, FreeBytes: 2097152 * 512}}, got)

	used := append([]byte(nil), buf...)
	binary.LittleEndian.PutUint32(used[12:], 4096)
	got, err = parseOpenBSDSwapents(used, binary.LittleEndian)
	require.NoError(t, err)
	assert.Equal(t, []*SwapDevice{{Name: "/dev/sd0b", UsedBytes: 4096 * 512, FreeBytes: (2097152 - 4096) * 512}}, got)
}

func TestParseOpenBSDSwapentsMalformed(t *testing.T) {
	buf, err := os.ReadFile(filepath.Join("testdata", "openbsd", "8.0-amd64", "swapent"))
	require.NoError(t, err)
	_, err = parseOpenBSDSwapents(buf[:1000], binary.LittleEndian)
	require.Error(t, err, "partial record")

	bad := append([]byte(nil), buf...)
	binary.LittleEndian.PutUint32(bad[12:], 3000000)
	_, err = parseOpenBSDSwapents(bad, binary.LittleEndian)
	require.Error(t, err, "more in use than the device holds")
}
