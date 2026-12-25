// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd

package mem

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

// sysctlUint and sysctlRaw read sysctls. Tests replace them.
var (
	sysctlUint = common.SysctlUint
	sysctlRaw  = unix.SysctlRaw
)

func VirtualMemory() (*VirtualMemoryStat, error) {
	return VirtualMemoryWithContext(context.Background())
}

func VirtualMemoryWithContext(_ context.Context) (*VirtualMemoryStat, error) {
	pageSize, err := sysctlUint("vm.stats.vm.v_page_size")
	if err != nil {
		return nil, err
	}
	physmem, err := sysctlUint("hw.physmem")
	if err != nil {
		return nil, err
	}

	free, err := sysctlUint("vm.stats.vm.v_free_count")
	if err != nil {
		return nil, err
	}
	active, err := sysctlUint("vm.stats.vm.v_active_count")
	if err != nil {
		return nil, err
	}
	inactive, err := sysctlUint("vm.stats.vm.v_inactive_count")
	if err != nil {
		return nil, err
	}
	buffers, err := sysctlUint("vfs.bufspace")
	if err != nil {
		return nil, err
	}
	wired, err := sysctlUint("vm.stats.vm.v_wire_count")
	if err != nil {
		return nil, err
	}
	// FreeBSD 11.1 replaced the cache queue with the laundry queue. kern.osreldate can't tell which one there is:
	// a system built from FreeBSD, such as MidnightBSD, has its own numbers.
	var cached uint64
	laundry, err := sysctlUint("vm.stats.vm.v_laundry_count")
	if err != nil {
		cached, err = sysctlUint("vm.stats.vm.v_cache_count")
		if err != nil {
			return nil, err
		}
	}

	p := pageSize
	ret := &VirtualMemoryStat{
		Total:    physmem,
		Free:     free * p,
		Active:   active * p,
		Inactive: inactive * p,
		Cached:   cached * p,
		Buffers:  buffers,
		Wired:    wired * p,
		Laundry:  laundry * p,
	}

	// Swap is best effort here: a failure leaves SwapTotal and SwapFree at 0
	// instead of failing the whole call. SwapMemory reports the error.
	if swapTotal, swapUsed, err := swapTotals(p); err == nil {
		ret.SwapTotal = swapTotal
		ret.SwapFree = swapTotal - swapUsed
	}

	ret.Available = ret.Inactive + ret.Cached + ret.Free + ret.Laundry
	ret.Used = ret.Total - ret.Available
	ret.UsedPercent = float64(ret.Used) / float64(ret.Total) * 100.0

	return ret, nil
}

// Return swapinfo
func SwapMemory() (*SwapMemoryStat, error) {
	return SwapMemoryWithContext(context.Background())
}

// Constants from vm/vm_param.h
const (
	XSWDEV_VERSION11 = 1
	XSWDEV_VERSION   = 2
)

// Types from vm/vm_param.h
type xswdev struct {
	Version uint32 // Version is the version
	Dev     uint64 // Dev is the device identifier
	Flags   int32  // Flags is the swap flags applied to the device
	NBlks   int32  // NBlks is the total number of blocks
	Used    int32  // Used is the number of blocks used
}

// xswdev11 is a compatibility for under FreeBSD 11
// sys/vm/swap_pager.c
type xswdev11 struct {
	Version uint32 // Version is the version
	Dev     uint32 // Dev is the device identifier
	Flags   int32  // Flags is the swap flags applied to the device
	NBlks   int32  // NBlks is the total number of blocks
	Used    int32  // Used is the number of blocks used
}

func SwapMemoryWithContext(_ context.Context) (*SwapMemoryStat, error) {
	pageSize, err := sysctlUint("vm.stats.vm.v_page_size")
	if err != nil {
		return nil, err
	}
	total, used, err := swapTotals(pageSize)
	if err != nil {
		return nil, err
	}

	s := &SwapMemoryStat{Total: total, Used: used, Free: total - used}
	if total != 0 {
		s.UsedPercent = float64(used) / float64(total) * 100
	}

	// Paging counters from sys/sys/vmmeter.h. The pgs counters are in pages;
	// gopsutil reports them in bytes. The fault counters are counts, and
	// v_io_faults counts the faults that needed I/O (major faults).
	for _, c := range []struct {
		name  string
		dst   *uint64
		scale uint64
	}{
		{"vm.stats.vm.v_swappgsin", &s.Sin, pageSize},
		{"vm.stats.vm.v_swappgsout", &s.Sout, pageSize},
		{"vm.stats.vm.v_vnodepgsin", &s.PgIn, pageSize},
		{"vm.stats.vm.v_vnodepgsout", &s.PgOut, pageSize},
		{"vm.stats.vm.v_vm_faults", &s.PgFault, 1},
		{"vm.stats.vm.v_io_faults", &s.PgMajFault, 1},
	} {
		v, err := sysctlUint(c.name)
		if err != nil {
			return nil, err
		}
		*c.dst = v * c.scale
	}

	return s, nil
}

// swapTotals returns the total and used swap in bytes, summed over every swap
// device. Both are 0 when no swap is configured.
func swapTotals(pageSize uint64) (total, used uint64, err error) {
	devs, err := swapDevs()
	if err != nil {
		return 0, 0, err
	}
	for _, d := range devs {
		total += d.total
		used += d.used
	}
	return total * pageSize, used * pageSize, nil
}

// swapDev is one vm.swap_info entry, in pages.
type swapDev struct {
	dev         uint64
	total, used uint64
}

// swapDevs reads every vm.swap_info entry.
func swapDevs() ([]swapDev, error) {
	n, err := sysctlUint("vm.nswapdev")
	if err != nil {
		return nil, err
	}

	ret := make([]swapDev, 0, n)
	for i := 0; i < int(n); i++ {
		buf, err := sysctlRaw("vm.swap_info", i)
		if err != nil {
			return nil, err
		}

		// first, try to parse with version 2
		xsw := (*xswdev)(unsafe.Pointer(&buf[0]))
		switch {
		case xsw.Version == XSWDEV_VERSION11:
			// this is version 1, so try to parse again
			xsw := (*xswdev11)(unsafe.Pointer(&buf[0]))
			if xsw.Version != XSWDEV_VERSION11 {
				return nil, errors.New("xswdev version mismatch(11)")
			}
			ret = append(ret, swapDev{dev: uint64(xsw.Dev), total: uint64(xsw.NBlks), used: uint64(xsw.Used)})
		case xsw.Version != XSWDEV_VERSION:
			return nil, errors.New("xswdev version mismatch")
		default:
			ret = append(ret, swapDev{dev: xsw.Dev, total: uint64(xsw.NBlks), used: uint64(xsw.Used)})
		}
	}
	return ret, nil
}

// devName returns the /dev name of a device number from kern.devname, the
// lookup devname(3) makes. Tests replace it.
var devName = func(dev uint64) (string, error) {
	name := []byte("kern.devname")
	buf := make([]byte, 64)
	n := uintptr(len(buf))
	if _, _, errno := unix.Syscall6(unix.SYS___SYSCTLBYNAME,
		uintptr(unsafe.Pointer(&name[0])), uintptr(len(name)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(&dev)), unsafe.Sizeof(dev)); errno != 0 {
		return "", errno
	}
	return common.ByteToString(buf[:n]), nil
}

func SwapDevices() ([]*SwapDevice, error) {
	return SwapDevicesWithContext(context.Background())
}

// SwapDevicesWithContext reads each device from vm.swap_info, the data
// swapctl(8) shows, without running it.
func SwapDevicesWithContext(_ context.Context) ([]*SwapDevice, error) {
	pageSize, err := sysctlUint("vm.stats.vm.v_page_size")
	if err != nil {
		return nil, err
	}
	devs, err := swapDevs()
	if err != nil {
		return nil, err
	}
	ret := make([]*SwapDevice, 0, len(devs))
	for _, d := range devs {
		name, err := devName(d.dev)
		if err != nil || name == "" {
			name = fmt.Sprintf("#%#x", d.dev)
		}
		ret = append(ret, &SwapDevice{
			Name:      "/dev/" + name,
			UsedBytes: d.used * pageSize,
			FreeBytes: (d.total - d.used) * pageSize,
		})
	}
	return ret, nil
}
