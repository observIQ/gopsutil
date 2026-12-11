// SPDX-License-Identifier: BSD-3-Clause
//go:build solaris

package mem

import (
	"context"
	"os"
	"os/exec"

	"github.com/tklauser/go-sysconf"
)

// VirtualMemory on illumos and Solaris reports the memory of the zone it runs in: the
// global zone's physical memory, or a non-global zone's memory cap (physical memory when
// uncapped), with what is available there and the swap totals.
func VirtualMemory() (*VirtualMemoryStat, error) {
	return VirtualMemoryWithContext(context.Background())
}

func VirtualMemoryWithContext(ctx context.Context) (*VirtualMemoryStat, error) {
	return sunosMemorySource().virtualMemory(ctx)
}

// sunosMemorySource reads memory figures from this system's commands and sysconf(3C).
func sunosMemorySource() sunosMemory {
	return sunosMemory{
		run:         invoke.CommandWithContext,
		swapPath:    sunosSwapPath(exec.LookPath),
		pageSize:    uint64(os.Getpagesize()),
		physPages:   func() (int64, error) { return sysconf.Sysconf(sysconf.SC_PHYS_PAGES) },
		avPhysPages: func() (int64, error) { return sysconf.Sysconf(sysconf.SC_AVPHYS_PAGES) },
	}
}

func SwapMemory() (*SwapMemoryStat, error) {
	return SwapMemoryWithContext(context.Background())
}

// SwapMemoryWithContext reports swap device totals from swap(8) -l and the paging
// counters from the per-CPU vm kstats.
func SwapMemoryWithContext(ctx context.Context) (*SwapMemoryStat, error) {
	return sunosSwapMemory(ctx, invoke.CommandWithContext, sunosSwapPath(exec.LookPath), uint64(os.Getpagesize()))
}

func SwapDevices() ([]*SwapDevice, error) {
	return SwapDevicesWithContext(context.Background())
}

func SwapDevicesWithContext(ctx context.Context) ([]*SwapDevice, error) {
	return sunosSwapDevices(ctx, invoke.CommandWithContext, sunosSwapPath(exec.LookPath))
}
