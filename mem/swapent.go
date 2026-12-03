// SPDX-License-Identifier: BSD-3-Clause

package mem

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// NetBSD struct swapent (sys/swap.h) offsets, the same on every arch. Only its
// size varies, with the alignment of its 64-bit se_dev.
const (
	swapentNblks = 12 // int, in DEV_BSIZE blocks
	swapentInuse = 16
	swapentPath  = 24
	devBsize     = 512
)

// parseNetBSDSwapents decodes the struct swapent array that NetBSD's
// swapctl(2) SWAP_STATS returns. size is sizeof(struct swapent) on this arch.
func parseNetBSDSwapents(buf []byte, order binary.ByteOrder, size int) ([]*SwapDevice, error) {
	if len(buf)%size != 0 {
		return nil, fmt.Errorf("swapent: %d bytes is not a whole number of %d-byte records", len(buf), size)
	}
	var ret []*SwapDevice
	for off := 0; off < len(buf); off += size {
		rec := buf[off : off+size]
		nblks := uint64(order.Uint32(rec[swapentNblks:]))
		inuse := uint64(order.Uint32(rec[swapentInuse:]))
		if inuse > nblks {
			return nil, fmt.Errorf("swapent: %d blocks in use of %d", inuse, nblks)
		}
		path := rec[swapentPath:]
		if i := bytes.IndexByte(path, 0); i >= 0 {
			path = path[:i]
		}
		ret = append(ret, &SwapDevice{
			Name:      string(path),
			UsedBytes: inuse * devBsize,
			FreeBytes: (nblks - inuse) * devBsize,
		})
	}
	return ret, nil
}
