// SPDX-License-Identifier: BSD-3-Clause

package mem

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// swapentLayout locates the fields of a struct swapent (sys/swap.h) that
// swapctl(2) SWAP_STATS returns. se_nblks and se_inuse are ints counting
// DEV_BSIZE blocks, and se_path is a NUL-terminated path.
type swapentLayout struct {
	size, nblks, inuse, path int
}

const devBsize = 512

// openbsdSwapent is the OpenBSD layout, the same on every arch, since every
// field is 32-bit: se_dev at 0, se_flags 4, se_nblks 8, se_inuse 12,
// se_priority 16, se_path[1024] 20.
var openbsdSwapent = swapentLayout{size: 1044, nblks: 8, inuse: 12, path: 20}

// netbsdSwapent returns the NetBSD layout. Its se_dev is 64-bit, so only the
// size varies by arch, with that field's alignment.
func netbsdSwapent(size int) swapentLayout {
	return swapentLayout{size: size, nblks: 12, inuse: 16, path: 24}
}

// parseNetBSDSwapents decodes the struct swapent array that NetBSD's
// swapctl(2) SWAP_STATS returns. size is sizeof(struct swapent) on this arch.
func parseNetBSDSwapents(buf []byte, order binary.ByteOrder, size int) ([]*SwapDevice, error) {
	return parseSwapents(buf, order, netbsdSwapent(size))
}

// parseOpenBSDSwapents decodes the struct swapent array that OpenBSD's
// swapctl(2) SWAP_STATS returns.
func parseOpenBSDSwapents(buf []byte, order binary.ByteOrder) ([]*SwapDevice, error) {
	return parseSwapents(buf, order, openbsdSwapent)
}

func parseSwapents(buf []byte, order binary.ByteOrder, l swapentLayout) ([]*SwapDevice, error) {
	if len(buf)%l.size != 0 {
		return nil, fmt.Errorf("swapent: %d bytes is not a whole number of %d-byte records", len(buf), l.size)
	}
	var ret []*SwapDevice
	for off := 0; off < len(buf); off += l.size {
		rec := buf[off : off+l.size]
		nblks := uint64(order.Uint32(rec[l.nblks:]))
		inuse := uint64(order.Uint32(rec[l.inuse:]))
		if inuse > nblks {
			return nil, fmt.Errorf("swapent: %d blocks in use of %d", inuse, nblks)
		}
		path := rec[l.path:]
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
