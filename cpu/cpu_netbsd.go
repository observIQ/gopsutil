// SPDX-License-Identifier: BSD-3-Clause
//go:build netbsd

package cpu

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"github.com/tklauser/go-sysconf"
	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

const (
	// sys/sysctl.h
	ctlKern    = 1  // "high kernel": proc, limits
	ctlHw      = 6  // CTL_HW
	kernCpTime = 51 // KERN_CPTIME
)

var ClocksPerSec = float64(100)

// sysctl readers. Tests replace them.
var (
	sysctlString = unix.Sysctl
	sysctlUint32 = unix.SysctlUint32
	sysctlUint64 = unix.SysctlUint64
	cpTime       = common.CallSyscall
)

func init() {
	clkTck, err := sysconf.Sysconf(sysconf.SC_CLK_TCK)
	// ignore errors
	if err == nil {
		ClocksPerSec = float64(clkTck)
	}
}

func Times(percpu bool) ([]TimesStat, error) {
	return TimesWithContext(context.Background(), percpu)
}

func TimesWithContext(_ context.Context, percpu bool) ([]TimesStat, error) {
	ret := make([]TimesStat, 0)
	if !percpu {
		mib := []int32{ctlKern, kernCpTime}
		buf, _, err := cpTime(mib)
		if err != nil {
			return ret, err
		}
		if len(buf) < int(unsafe.Sizeof(cpuTimes{})) {
			return ret, fmt.Errorf("unexpected size: kern.cp_time, %d", len(buf))
		}
		times := (*cpuTimes)(unsafe.Pointer(&buf[0]))
		ret = append(ret, TimesStat{
			CPU:    "cpu-total",
			User:   float64(times.User) / ClocksPerSec,
			Nice:   float64(times.Nice) / ClocksPerSec,
			System: float64(times.Sys) / ClocksPerSec,
			Idle:   float64(times.Idle) / ClocksPerSec,
			Irq:    float64(times.Intr) / ClocksPerSec,
		})
		return ret, nil
	}

	ncpu, err := sysctlUint32("hw.ncpu")
	if err != nil {
		return ret, err
	}

	var i uint32
	for i = 0; i < ncpu; i++ {
		mib := []int32{ctlKern, kernCpTime, int32(i)}
		buf, _, err := cpTime(mib)
		if err != nil {
			return ret, err
		}
		if len(buf) < int(unsafe.Sizeof(cpuTimes{})) {
			continue
		}

		stats := (*cpuTimes)(unsafe.Pointer(&buf[0]))
		ret = append(ret, TimesStat{
			CPU:    fmt.Sprintf("cpu%d", i),
			User:   float64(stats.User) / ClocksPerSec,
			Nice:   float64(stats.Nice) / ClocksPerSec,
			System: float64(stats.Sys) / ClocksPerSec,
			Idle:   float64(stats.Idle) / ClocksPerSec,
			Irq:    float64(stats.Intr) / ClocksPerSec,
		})
	}

	return ret, nil
}

// Returns only one (minimal) CPUInfoStat on NetBSD
func Info() ([]InfoStat, error) {
	return InfoWithContext(context.Background())
}

func InfoWithContext(_ context.Context) ([]InfoStat, error) {
	ncpu, err := sysctlUint32("hw.ncpuonline")
	if err != nil {
		return nil, err
	}
	return []InfoStat{{
		Cores:     int32(ncpu),
		ModelName: cpuModelName(),
		Mhz:       cpuMhz(),
	}}, nil
}

// cpuModelName returns the first CPU name the kernel reports: the x86 brand
// string, then the DMI processor version, then hw.model. Many machines have
// no DMI processor version, so none of them is required.
func cpuModelName() string {
	for _, name := range []string{"machdep.cpu_brand", "machdep.dmi.processor-version", "hw.model"} {
		if v, err := sysctlString(name); err == nil {
			if v = strings.TrimSpace(v); v != "" {
				return v
			}
		}
	}
	return ""
}

// cpuMhz returns the measured TSC frequency on x86, or else the DMI processor
// frequency. DMI often holds a nominal value on virtual machines, so it comes
// second. It returns 0 when neither exists.
func cpuMhz() float64 {
	if hz, err := sysctlUint64("machdep.tsc_freq"); err == nil && hz > 0 {
		return float64(hz) / 1e6
	}
	if v, err := sysctlString("machdep.dmi.processor-frequency"); err == nil {
		var mhz float64
		if _, err := fmt.Sscanf(v, "%f", &mhz); err == nil {
			return mhz
		}
	}
	return 0
}

func CountsWithContext(_ context.Context, logical bool) (int, error) {
	if logical {
		return runtime.NumCPU(), nil
	}
	ncpu, err := sysctlUint32("hw.ncpu")
	if err != nil {
		return 0, err
	}
	lines, _ := common.ReadLines(dmesgBoot) // no file means no topology
	return countCores(onlineCPUs(int(ncpu)), dmesgTopology(lines)), nil
}

// cpuState is cpustate_t of cpuio.h.
type cpuState struct {
	ID        uint32
	Online    uint8
	Intr      uint8
	_         [2]uint8
	LastMod   int32
	Name      [16]byte
	LastModHi int32
	IntrCnt   uint32
	HwID      uint32
	_         uint32
}

// onlineCPUs returns the CPUs that cpuctl(8) has not taken offline, or all of them if /dev/cpuctl can't
// tell. Every user can open it for reading.
func onlineCPUs(ncpu int) []int {
	const iocCPUGetState = 0xc0000000 | uint(unsafe.Sizeof(cpuState{}))<<16 | 'c'<<8 | 1

	online := make([]int, 0, ncpu)
	f, err := os.Open("/dev/cpuctl")
	if err == nil {
		defer f.Close()
	}
	for i := 0; i < ncpu; i++ {
		if f != nil {
			st := cpuState{ID: uint32(i)}
			_, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), uintptr(iocCPUGetState), uintptr(unsafe.Pointer(&st)))
			if errno == 0 && st.Online == 0 {
				continue
			}
		}
		online = append(online, i)
	}
	return online
}
