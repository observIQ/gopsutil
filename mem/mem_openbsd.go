// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd

package mem

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func GetPageSize() (uint64, error) {
	return GetPageSizeWithContext(context.Background())
}

func GetPageSizeWithContext(_ context.Context) (uint64, error) {
	uvmexp, err := unix.SysctlUvmexp("vm.uvmexp")
	if err != nil {
		return 0, err
	}
	return uint64(uvmexp.Pagesize), nil
}

func VirtualMemory() (*VirtualMemoryStat, error) {
	return VirtualMemoryWithContext(context.Background())
}

func VirtualMemoryWithContext(_ context.Context) (*VirtualMemoryStat, error) {
	uvmexp, err := unix.SysctlUvmexp("vm.uvmexp")
	if err != nil {
		return nil, err
	}
	p := uint64(uvmexp.Pagesize)

	mib := []int32{CTLVfs, VfsGeneric, VfsBcacheStat}
	buf, length, err := common.CallSyscall(mib)
	if err != nil {
		return nil, err
	}
	if length < sizeOfBcachestats {
		return nil, fmt.Errorf("short syscall ret %d bytes", length)
	}
	var bcs Bcachestats
	br := bytes.NewReader(buf)
	if err := binary.Read(br, binary.NativeEndian, &bcs); err != nil {
		return nil, err
	}
	// On OpenBSD, the buffer cache is the closest equivalent to both
	// Linux's Buffers and Cached memory.
	bcache := uint64(bcs.Numbufpages) * p

	ret := &VirtualMemoryStat{
		Total:    uint64(uvmexp.Npages) * p,
		Free:     uint64(uvmexp.Free) * p,
		Active:   uint64(uvmexp.Active) * p,
		Inactive: uint64(uvmexp.Inactive) * p,
		Cached:   bcache,
		Buffers:  bcache,
		Wired:    uint64(uvmexp.Wired) * p,
	}

	uvmSwapFromUvmexp(uvmexp).applyTo(ret)

	ret.Available = ret.Inactive + ret.Cached + ret.Free
	ret.Used = ret.Total - ret.Available
	ret.UsedPercent = float64(ret.Used) / float64(ret.Total) * 100.0

	return ret, nil
}

// SwapMemory returns swap usage and paging counters from uvmexp.
func SwapMemory() (*SwapMemoryStat, error) {
	return SwapMemoryWithContext(context.Background())
}

func SwapMemoryWithContext(_ context.Context) (*SwapMemoryStat, error) {
	uvmexp, err := unix.SysctlUvmexp("vm.uvmexp")
	if err != nil {
		return nil, err
	}
	return uvmSwapFromUvmexp(uvmexp).swapMemoryStat(), nil
}

// uvmSwapFromUvmexp picks the swap and paging counters out of uvmexp. The kernel counts pages swapped in as
// pageins, one page each, and never sets pgswapin. A fault waits for a pager to read swap (pageins) or a
// file (fltget). The counters are 32 bits wide and wrap.
func uvmSwapFromUvmexp(u *unix.Uvmexp) uvmSwap {
	return uvmSwap{
		pageSize:  uint64(u.Pagesize),
		swPages:   uint64(u.Swpages),
		swInUse:   uint64(u.Swpginuse),
		swOnly:    uint64(u.Swpgonly),
		pgSwapIn:  uint64(uint32(u.Pageins)),
		pgSwapOut: uint64(uint32(u.Pgswapout)),
		faults:    uint64(uint32(u.Faults)),
		majFaults: uint64(uint32(u.Pageins)) + uint64(uint32(u.Fltget)),
	}
}
