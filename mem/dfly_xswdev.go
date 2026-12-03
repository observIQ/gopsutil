// SPDX-License-Identifier: BSD-3-Clause

package mem

import (
	"encoding/binary"
	"fmt"
)

// DragonFly struct xswdev (vm/vm_param.h), DragonFly 6.4 amd64:
//
//	size_t xsw_size;    0
//	int    xsw_version; 8
//	int    xsw_flags;   12
//	dev_t  xsw_dev;     16 (uint32)
//	size_t xsw_blksize; 24
//	size_t xsw_nblks;   32
//	size_t xsw_used;    40
const (
	sizeOfDragonFlyXswdev  = 48
	dragonflyXswdevVersion = 1
)

// dflySwapDev is one DragonFly struct xswdev from vm.swap_info_array.
// nblks and used count blocks of blksize bytes.
type dflySwapDev struct {
	dev         uint32
	blksize     uint64
	nblks, used uint64
}

// parseDragonFlyXswdev decodes vm.swap_info_array, the array swapinfo(8)
// reads through kvm_getswapinfo(3). The kernel returns every swap slot, so
// slots with no blocks are left out.
func parseDragonFlyXswdev(buf []byte, order binary.ByteOrder) ([]dflySwapDev, error) {
	if len(buf)%sizeOfDragonFlyXswdev != 0 {
		return nil, fmt.Errorf("vm.swap_info_array: %d bytes is not a whole number of %d-byte entries", len(buf), sizeOfDragonFlyXswdev)
	}
	var ret []dflySwapDev
	for off := 0; off < len(buf); off += sizeOfDragonFlyXswdev {
		x := buf[off : off+sizeOfDragonFlyXswdev]
		if size := order.Uint64(x[0:]); size != sizeOfDragonFlyXswdev {
			return nil, fmt.Errorf("vm.swap_info_array: xsw_size %d, want %d", size, sizeOfDragonFlyXswdev)
		}
		if v := int32(order.Uint32(x[8:])); v != dragonflyXswdevVersion {
			return nil, fmt.Errorf("vm.swap_info_array: xsw_version %d, want %d", v, dragonflyXswdevVersion)
		}
		d := dflySwapDev{
			dev:     order.Uint32(x[16:]),
			blksize: order.Uint64(x[24:]),
			nblks:   order.Uint64(x[32:]),
			used:    order.Uint64(x[40:]),
		}
		if d.nblks == 0 {
			continue
		}
		ret = append(ret, d)
	}
	return ret, nil
}
