// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package mem

import (
	"context"
	"encoding/binary"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

func GetPageSize() (uint64, error) {
	return GetPageSizeWithContext(context.Background())
}

func GetPageSizeWithContext(_ context.Context) (uint64, error) {
	uvmexp, err := unix.SysctlUvmexp("vm.uvmexp2")
	if err != nil {
		return 0, err
	}
	return uint64(uvmexp.Pagesize), nil
}

func VirtualMemory() (*VirtualMemoryStat, error) {
	return VirtualMemoryWithContext(context.Background())
}

func VirtualMemoryWithContext(_ context.Context) (*VirtualMemoryStat, error) {
	uvmexp, err := unix.SysctlUvmexp("vm.uvmexp2")
	if err != nil {
		return nil, err
	}
	bufmem, err := sysctlUint("vm.bufmem")
	if err != nil {
		return nil, err
	}
	return virtualMemoryFromUvmexp(uvmexp, bufmem), nil
}

// virtualMemoryFromUvmexp builds VirtualMemoryStat from uvmexp2 and the
// buffer memory in bytes (vm.bufmem).
func virtualMemoryFromUvmexp(uvmexp *unix.Uvmexp, bufmem uint64) *VirtualMemoryStat {
	p := uint64(uvmexp.Pagesize)

	ret := &VirtualMemoryStat{
		Total:    uint64(uvmexp.Npages) * p,
		Free:     uint64(uvmexp.Free) * p,
		Active:   uint64(uvmexp.Active) * p,
		Inactive: uint64(uvmexp.Inactive) * p,
		Cached:   uint64(uvmexp.Filepages+uvmexp.Execpages) * p,
		Wired:    uint64(uvmexp.Wired) * p,
		Buffers:  bufmem,
	}

	uvmSwapFromUvmexp(uvmexp).applyTo(ret)

	// File and executable pages are on the active and inactive queues, so
	// Inactive is not added: that would count them twice. Inactive anonymous
	// pages can only be freed by swapping, so they are not available.
	ret.Available = ret.Free + ret.Cached
	ret.Used = ret.Total - ret.Available
	ret.UsedPercent = float64(ret.Used) / float64(ret.Total) * 100.0

	return ret
}

// SwapMemory returns swap usage and paging counters from uvmexp.
func SwapMemory() (*SwapMemoryStat, error) {
	return SwapMemoryWithContext(context.Background())
}

func SwapMemoryWithContext(_ context.Context) (*SwapMemoryStat, error) {
	uvmexp, err := unix.SysctlUvmexp("vm.uvmexp2")
	if err != nil {
		return nil, err
	}
	return uvmSwapFromUvmexp(uvmexp).swapMemoryStat(), nil
}

// uvmSwapFromUvmexp picks the swap and paging counters out of uvmexp. The kernel counts pages swapped in as
// pageins, one page each, and always sets pgswapin to 0. A fault waits for a pager to read swap (pageins)
// or a file (fltget).
func uvmSwapFromUvmexp(u *unix.Uvmexp) uvmSwap {
	return uvmSwap{
		pageSize:  uint64(u.Pagesize),
		swPages:   uint64(u.Swpages),
		swInUse:   uint64(u.Swpginuse),
		swOnly:    uint64(u.Swpgonly),
		pgSwapIn:  uint64(u.Pageins),
		pgSwapOut: uint64(u.Pgswapout),
		faults:    uint64(u.Faults),
		majFaults: uint64(u.Pageins + u.Fltget),
	}
}

// sizeOfSwapent returns sizeof(struct swapent): 24 bytes of fields and a
// 1025-byte path, padded to the alignment of the 64-bit se_dev. The C ABI
// aligns it to 8 bytes everywhere but i386. Go's own struct layout cannot be
// used, since Go aligns 64-bit fields to 4 bytes on 32-bit ARM.
func sizeOfSwapent() int {
	if runtime.GOARCH == "386" {
		return 1052
	}
	return 1056
}

const (
	swapNswap = 3  // SWAP_NSWAP
	swapStats = 10 // SWAP_STATS
)

func SwapDevices() ([]*SwapDevice, error) {
	return SwapDevicesWithContext(context.Background())
}

// SwapDevicesWithContext reads each device with swapctl(2) SWAP_STATS, the
// call swapctl(8) makes, without running it.
func SwapDevicesWithContext(_ context.Context) ([]*SwapDevice, error) {
	n, _, errno := unix.Syscall(unix.SYS_SWAPCTL, swapNswap, 0, 0)
	if errno != 0 {
		return nil, errno
	}
	if n == 0 {
		return nil, nil
	}
	size := sizeOfSwapent()
	buf := make([]byte, int(n)*size)
	got, _, errno := unix.Syscall(unix.SYS_SWAPCTL, swapStats, uintptr(unsafe.Pointer(&buf[0])), n)
	if errno != 0 {
		return nil, errno
	}
	got = min(got, n)
	return parseNetBSDSwapents(buf[:int(got)*size], binary.NativeEndian, size)
}

// decodeSysctlUint decodes an unsigned integer sysctl value of 4 or 8 bytes.
// Some sysctls, such as vm.bufmem, are a C long, which is 4 bytes on 32-bit
// kernels, so unix.SysctlUint64 fails there with EIO.
func decodeSysctlUint(b []byte) (uint64, error) {
	switch len(b) {
	case 4:
		return uint64(binary.NativeEndian.Uint32(b)), nil
	case 8:
		return binary.NativeEndian.Uint64(b), nil
	default:
		return 0, fmt.Errorf("unexpected sysctl value size %d", len(b))
	}
}

// sysctlUint reads an unsigned integer sysctl of either width.
func sysctlUint(name string) (uint64, error) {
	b, err := unix.SysctlRaw(name)
	if err != nil {
		return 0, err
	}
	v, err := decodeSysctlUint(b)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	return v, nil
}
