// SPDX-License-Identifier: BSD-3-Clause
//go:build dragonfly

package mem

import (
	"context"
	"encoding/binary"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

func VirtualMemory() (*VirtualMemoryStat, error) {
	return VirtualMemoryWithContext(context.Background())
}

func VirtualMemoryWithContext(_ context.Context) (*VirtualMemoryStat, error) {
	v, err := sysctlUints(
		"vm.stats.vm.v_page_size",
		"hw.physmem",
		"vm.stats.vm.v_free_count",
		"vm.stats.vm.v_active_count",
		"vm.stats.vm.v_inactive_count",
		"vm.stats.vm.v_cache_count",
		"vm.stats.vm.v_wire_count",
		"vfs.bufspace",
	)
	if err != nil {
		return nil, err
	}
	p := v[0]
	ret := &VirtualMemoryStat{
		Total:    v[1],
		Free:     v[2] * p,
		Active:   v[3] * p,
		Inactive: v[4] * p,
		Cached:   v[5] * p,
		Wired:    v[6] * p,
		Buffers:  v[7],
	}

	// Swap is best effort here: a failure leaves SwapTotal and SwapFree at 0
	// instead of failing the whole call. SwapMemory reports the error.
	if devs, err := swapDevs(); err == nil {
		total, used := swapTotals(devs)
		ret.SwapTotal = total
		ret.SwapFree = total - used
	}

	ret.Available = ret.Inactive + ret.Cached + ret.Free
	ret.Used = ret.Total - ret.Available
	ret.UsedPercent = float64(ret.Used) / float64(ret.Total) * 100.0

	return ret, nil
}

func SwapMemory() (*SwapMemoryStat, error) {
	return SwapMemoryWithContext(context.Background())
}

// SwapMemoryWithContext reports swap space from vm.swap_info_array and the
// paging counters from vm.stats.vm. DragonFly has no major-fault counter, so
// PgMajFault stays 0.
func SwapMemoryWithContext(_ context.Context) (*SwapMemoryStat, error) {
	devs, err := swapDevs()
	if err != nil {
		return nil, err
	}
	total, used := swapTotals(devs)
	s := &SwapMemoryStat{Total: total, Used: used, Free: total - used}
	if total != 0 {
		s.UsedPercent = float64(used) / float64(total) * 100
	}

	v, err := sysctlUints(
		"vm.stats.vm.v_page_size",
		"vm.stats.vm.v_swappgsin",
		"vm.stats.vm.v_swappgsout",
		"vm.stats.vm.v_vnodepgsin",
		"vm.stats.vm.v_vnodepgsout",
		"vm.stats.vm.v_vm_faults",
	)
	if err != nil {
		return nil, err
	}
	p := v[0]
	s.Sin = v[1] * p
	s.Sout = v[2] * p
	s.PgIn = v[3] * p
	s.PgOut = v[4] * p
	s.PgFault = v[5]
	return s, nil
}

func SwapDevices() ([]*SwapDevice, error) {
	return SwapDevicesWithContext(context.Background())
}

// SwapDevicesWithContext reads each device from vm.swap_info_array, the data
// swapinfo(8) shows, without running it.
func SwapDevicesWithContext(_ context.Context) ([]*SwapDevice, error) {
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
			UsedBytes: d.used * d.blksize,
			FreeBytes: (d.nblks - d.used) * d.blksize,
		})
	}
	return ret, nil
}

func swapDevs() ([]dflySwapDev, error) {
	buf, err := unix.SysctlRaw("vm.swap_info_array")
	if err != nil {
		return nil, err
	}
	return parseDragonFlyXswdev(buf, binary.NativeEndian)
}

// swapTotals returns the total and used swap in bytes over every device.
func swapTotals(devs []dflySwapDev) (total, used uint64) {
	for _, d := range devs {
		total += d.nblks * d.blksize
		used += d.used * d.blksize
	}
	return total, used
}

// sysctlUints reads unsigned integer sysctls, which are 4 or 8 bytes wide
// depending on the name.
func sysctlUints(names ...string) ([]uint64, error) {
	ret := make([]uint64, len(names))
	for i, name := range names {
		b, err := unix.SysctlRaw(name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		switch len(b) {
		case 4:
			ret[i] = uint64(binary.NativeEndian.Uint32(b))
		case 8:
			ret[i] = binary.NativeEndian.Uint64(b)
		default:
			return nil, fmt.Errorf("%s: unexpected size %d", name, len(b))
		}
	}
	return ret, nil
}

// devName returns the /dev name of a device number from kern.devname, the
// lookup devname(3) makes: the device number is the sysctl's new value.
func devName(dev uint32) (string, error) {
	mib, err := nameToMIB("kern.devname")
	if err != nil {
		return "", err
	}
	buf := make([]byte, 64)
	n := uintptr(len(buf))
	if _, _, errno := unix.Syscall6(unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&mib[0])), uintptr(len(mib)),
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(&dev)), unsafe.Sizeof(dev)); errno != 0 {
		return "", errno
	}
	return common.ByteToString(buf[:n]), nil
}

// nameToMIB translates a sysctl name to its MIB through the sysctl.name2oid
// node ({0, 3}), as sysctlbyname(3) does.
func nameToMIB(name string) ([]int32, error) {
	q := []int32{0, 3}
	mib := make([]int32, 24)
	n := uintptr(len(mib) * 4)
	p := []byte(name)
	if _, _, errno := unix.Syscall6(unix.SYS___SYSCTL,
		uintptr(unsafe.Pointer(&q[0])), uintptr(len(q)),
		uintptr(unsafe.Pointer(&mib[0])), uintptr(unsafe.Pointer(&n)),
		uintptr(unsafe.Pointer(&p[0])), uintptr(len(p))); errno != 0 {
		return nil, errno
	}
	return mib[:n/4], nil
}
