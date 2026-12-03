// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd && !ppc64

package mem

import (
	"context"
	"encoding/binary"
	"unsafe"
)

// swapctl(2) commands (sys/swap.h).
const (
	swapNswap = 3 // SWAP_NSWAP
	swapStats = 4 // SWAP_STATS
)

func SwapDevices() ([]*SwapDevice, error) {
	return SwapDevicesWithContext(context.Background())
}

// SwapDevicesWithContext reads each device with swapctl(2) SWAP_STATS, the
// call swapctl(8) makes, without running it.
func SwapDevicesWithContext(_ context.Context) ([]*SwapDevice, error) {
	n, err := swapctl(swapNswap, nil, 0)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n*openbsdSwapent.size)
	got, err := swapctl(swapStats, unsafe.Pointer(&buf[0]), n)
	if err != nil {
		return nil, err
	}
	got = min(got, n)
	return parseOpenBSDSwapents(buf[:got*openbsdSwapent.size], binary.NativeEndian)
}
