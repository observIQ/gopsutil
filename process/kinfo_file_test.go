// SPDX-License-Identifier: BSD-3-Clause

package process

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kinfoFileRecord builds one kinfo_file record of the given size.
func kinfoFileRecord(order binary.ByteOrder, size int, fd int32) []byte {
	b := make([]byte, size)
	order.PutUint32(b[0:], uint32(size))
	order.PutUint32(b[4:], 1) // KF_TYPE_VNODE
	order.PutUint32(b[8:], uint32(fd))
	return b
}

func TestCountKinfoFileFDs(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(order.String(), func(t *testing.T) {
			var buf []byte
			// cwd, root and text entries carry negative descriptors and are not open files.
			for _, fd := range []int32{-1, -2, -5} {
				buf = append(buf, kinfoFileRecord(order, 1392, fd)...)
			}
			// Records are packed, so their sizes differ.
			for i, fd := range []int32{0, 1, 2, 7} {
				buf = append(buf, kinfoFileRecord(order, 1392-8*i, fd)...)
			}
			got, err := countKinfoFileFDs(buf, order)
			require.NoError(t, err)
			assert.Equal(t, int32(4), got)
		})
	}
}

func TestCountKinfoFileFDsMalformed(t *testing.T) {
	order := binary.LittleEndian
	good := kinfoFileRecord(order, 64, 3)

	_, err := countKinfoFileFDs(append(good, 1, 2, 3), order)
	require.Error(t, err, "trailing bytes shorter than a header")

	bad := kinfoFileRecord(order, 64, 4)
	order.PutUint32(bad[0:], 8)
	_, err = countKinfoFileFDs(append(good, bad...), order)
	require.Error(t, err, "record size smaller than its header")

	long := kinfoFileRecord(order, 64, 5)
	order.PutUint32(long[0:], 128)
	_, err = countKinfoFileFDs(append(good, long...), order)
	require.Error(t, err, "record size past the end of the buffer")
}

func TestSplitNulStrings(t *testing.T) {
	assert.Equal(t, []string{"HOME=/root", "PATH=/bin", "EMPTY="},
		splitNulStrings([]byte("HOME=/root\x00PATH=/bin\x00EMPTY=\x00")))
	assert.Equal(t, []string{"A=1"}, splitNulStrings([]byte("A=1")))
	assert.Empty(t, splitNulStrings(nil))
	assert.Empty(t, splitNulStrings([]byte{0}))
}

func fixedKinfoFiles(order binary.ByteOrder, size, fdOffset int, fds ...int32) []byte {
	buf := make([]byte, size*len(fds))
	for i, fd := range fds {
		order.PutUint32(buf[i*size+fdOffset:], uint32(fd))
	}
	return buf
}

func TestCountFixedKinfoFileFDs(t *testing.T) {
	// OpenBSD 8.0: sizeof(struct kinfo_file) is 632 and fd_fd is at 380.
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		t.Run(order.String(), func(t *testing.T) {
			// text, cwd, root and trace entries carry negative descriptors.
			buf := fixedKinfoFiles(order, 632, 380, -1, -2, -3, -4, 0, 1, 2, 9)
			got, err := countFixedKinfoFileFDs(buf, order, sizeOfOpenBSDKinfoFile, openBSDKinfoFileFDOffset)
			require.NoError(t, err)
			assert.Equal(t, int32(4), got)
		})
	}
}

func TestCountFixedKinfoFileFDsMalformed(t *testing.T) {
	order := binary.LittleEndian
	buf := fixedKinfoFiles(order, 632, 380, 0, 1)
	_, err := countFixedKinfoFileFDs(buf[:len(buf)-1], order, sizeOfOpenBSDKinfoFile, openBSDKinfoFileFDOffset)
	require.Error(t, err, "partial record")
}
