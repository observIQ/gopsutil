// SPDX-License-Identifier: BSD-3-Clause
package cpu

import (
	"context"
	"fmt"
	"reflect"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"unsafe"

	"github.com/tklauser/go-sysconf"
	"golang.org/x/sys/unix"

	"github.com/shirou/gopsutil/v4/internal/common"
)

var (
	ClocksPerSec   = float64(128)
	cpuMatch       = regexp.MustCompile(`^CPU:`)
	originMatch    = regexp.MustCompile(`Origin\s*=\s*"(.+)"\s+Id\s*=\s*0x([0-9a-fA-F]+)\s+Stepping\s*=\s*(\d+)`)
	featuresMatch  = regexp.MustCompile(`Features=.+<(.+)>`)
	featuresMatch2 = regexp.MustCompile(`Features2=[a-f\dx]+<(.+)>`)
	cpuEnd         = regexp.MustCompile(`^Trying to mount root`)
	cpuTimesSize   int
	emptyTimes     cpuTimes
)

func init() {
	clkTck, err := sysconf.Sysconf(sysconf.SC_CLK_TCK)
	// ignore errors
	if err == nil {
		ClocksPerSec = float64(clkTck)
	}
}

// kern.cp_time and kern.cp_times count microseconds, not clock ticks
// (sys/kern/kern_clock.c).
const cpTimeUnit = 1e6

func timeStat(name string, t *cpuTimes) *TimesStat {
	return &TimesStat{
		User:   float64(t.User) / cpTimeUnit,
		Nice:   float64(t.Nice) / cpTimeUnit,
		System: float64(t.Sys) / cpTimeUnit,
		Idle:   float64(t.Idle) / cpTimeUnit,
		Irq:    float64(t.Intr) / cpTimeUnit,
		CPU:    name,
	}
}

func Times(percpu bool) ([]TimesStat, error) {
	return TimesWithContext(context.Background(), percpu)
}

func TimesWithContext(_ context.Context, percpu bool) ([]TimesStat, error) {
	if percpu {
		buf, err := unix.SysctlRaw("kern.cp_times")
		if err != nil {
			return nil, err
		}

		// We can't do this in init due to the conflict with cpu.init()
		if cpuTimesSize == 0 {
			cpuTimesSize = int(reflect.TypeOf(cpuTimes{}).Size())
		}

		ncpus := len(buf) / cpuTimesSize
		ret := make([]TimesStat, 0, ncpus)
		for i := 0; i < ncpus; i++ {
			times := (*cpuTimes)(unsafe.Pointer(&buf[i*cpuTimesSize]))
			if *times == emptyTimes {
				// CPU not present
				continue
			}
			ret = append(ret, *timeStat(fmt.Sprintf("cpu%d", len(ret)), times))
		}
		return ret, nil
	}

	buf, err := unix.SysctlRaw("kern.cp_time")
	if err != nil {
		return nil, err
	}

	times := (*cpuTimes)(unsafe.Pointer(&buf[0]))
	return []TimesStat{*timeStat("cpu-total", times)}, nil
}

// Returns only one InfoStat on DragonflyBSD.  The information regarding core
// count, however is accurate and it is assumed that all InfoStat attributes
// are the same across CPUs.
func Info() ([]InfoStat, error) {
	return InfoWithContext(context.Background())
}

func InfoWithContext(_ context.Context) ([]InfoStat, error) {
	c, err := parseDmesgBoot(dmesgBoot)
	if err != nil {
		return nil, err
	}

	var u32 uint32
	if u32, err = unix.SysctlUint32("hw.clockrate"); err != nil {
		return nil, err
	}
	c.Mhz = float64(u32)

	var num int
	var buf string
	if buf, err = unix.Sysctl("hw.cpu_topology.tree"); err != nil {
		return nil, err
	}
	num = strings.Count(buf, "CHIP")
	c.Cores = int32(strings.Count(string(buf), "CORE") / num)

	if c.ModelName, err = unix.Sysctl("hw.model"); err != nil {
		return nil, err
	}

	ret := make([]InfoStat, num)
	for i := 0; i < num; i++ {
		ret[i] = c
	}

	return ret, nil
}

func parseDmesgBoot(fileName string) (InfoStat, error) {
	c := InfoStat{}
	lines, err := common.ReadLines(fileName)
	if err != nil {
		return c, fmt.Errorf("could not read %s: %w", fileName, err)
	}

	for _, line := range lines {
		if matches := cpuEnd.FindStringSubmatch(line); matches != nil {
			break
		} else if matches := originMatch.FindStringSubmatch(line); matches != nil {
			c.VendorID = matches[1]
			id, err := strconv.ParseUint(matches[2], 16, 32)
			if err != nil {
				return c, fmt.Errorf("unable to parse DragonflyBSD CPU Id from %q: %w", line, err)
			}
			c.Family, c.Model = cpuidFamilyModel(uint32(id))
			t, err := strconv.ParseInt(matches[3], 10, 32)
			if err != nil {
				return c, fmt.Errorf("unable to parse DragonflyBSD CPU stepping information from %q: %w", line, err)
			}
			c.Stepping = int32(t)
		} else if matches := featuresMatch.FindStringSubmatch(line); matches != nil {
			for _, v := range strings.Split(matches[1], ",") {
				c.Flags = append(c.Flags, strings.ToLower(v))
			}
		} else if matches := featuresMatch2.FindStringSubmatch(line); matches != nil {
			for _, v := range strings.Split(matches[1], ",") {
				c.Flags = append(c.Flags, strings.ToLower(v))
			}
		}
	}

	return c, nil
}

func CountsWithContext(_ context.Context, logical bool) (int, error) {
	if logical {
		return runtime.NumCPU(), nil
	}
	ncpu, err := unix.SysctlUint32("hw.ncpu")
	if err != nil {
		return 0, err
	}
	online := make([]int, 0, ncpu) // DragonFly can't take a CPU offline
	topo := map[int]coreID{}
	for i := 0; i < int(ncpu); i++ {
		online = append(online, i)
		// The kernel leaves these out where it could not detect them.
		pkg, errPkg := unix.SysctlUint32(fmt.Sprintf("hw.cpu_topology.cpu%d.physical_id", i))
		core, errCore := unix.SysctlUint32(fmt.Sprintf("hw.cpu_topology.cpu%d.core_id", i))
		if errPkg == nil && errCore == nil {
			topo[i] = coreID{pkg: int(pkg), core: int(core)}
		}
	}
	return countCores(online, topo), nil
}

// cpuidFamilyModel decodes the family and model from a CPUID leaf 1
// signature, the "Id" DragonFly's dmesg prints. They are decimal, as on Linux.
func cpuidFamilyModel(id uint32) (family, model string) {
	fam := (id >> 8) & 0xf
	mod := (id >> 4) & 0xf
	if fam == 0xf {
		fam += (id >> 20) & 0xff
	}
	if fam == 0x6 || fam >= 0xf {
		mod |= ((id >> 16) & 0xf) << 4
	}
	return strconv.FormatUint(uint64(fam), 10), strconv.FormatUint(uint64(mod), 10)
}
