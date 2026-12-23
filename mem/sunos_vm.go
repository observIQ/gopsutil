// SPDX-License-Identifier: BSD-3-Clause
package mem

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// sunosRunner runs a command and returns its output with stderr merged in, as
// common.Invoke does. Tests replace it with a fake.
type sunosRunner func(ctx context.Context, name string, arg ...string) ([]byte, error)

const swapCommand = "swap"

// sunosSwapPath finds swap(8), which lives in /usr/sbin, outside many service PATHs.
func sunosSwapPath(lookPath func(string) (string, error)) string {
	if p, err := lookPath(swapCommand); err == nil {
		return p
	}
	return "/usr/sbin/" + swapCommand
}

// sunosSwapMemory reports swap device totals from swap(8) -l and the paging counters from
// the per-CPU vm kstats. swap -l can fail where the kstats still work (a non-global zone may
// not list the swap devices), so the device totals are best effort and stay 0 then.
func sunosSwapMemory(ctx context.Context, run sunosRunner, swapPath string, pageSize uint64) (*SwapMemoryStat, error) {
	out, err := run(ctx, "kstat", "-p", "cpu::vm:")
	if err != nil {
		return nil, fmt.Errorf("could not execute kstat: %w", err)
	}
	ret, err := parseSunOSKstatVM(string(out), pageSize)
	if err != nil {
		return nil, err
	}
	if devices, err := sunosSwapDevices(ctx, run, swapPath); err == nil {
		ret.Total, ret.Free = sunosSwapTotals(devices)
	}
	ret.Used = ret.Total - ret.Free
	if ret.Total > 0 {
		ret.UsedPercent = float64(ret.Used) / float64(ret.Total) * 100.0
	}
	return ret, nil
}

// sunosSwapDevices lists the swap devices from swap(8) -l.
func sunosSwapDevices(ctx context.Context, run sunosRunner, swapPath string) ([]*SwapDevice, error) {
	output, err := run(ctx, swapPath, "-l")
	// swap -l exits 1 when the system has no swap device, and says so on stderr.
	if sunosNoSwapDevices(string(output)) {
		return []*SwapDevice{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("could not execute %q: %w", swapCommand, err)
	}
	return parseSwapsCommandOutput(string(output))
}

// parseSunOSKstatVM sums the per-CPU vm kstats from `kstat -p cpu::vm:` (illumos and
// Solaris). The kernel counts swap and paging in pages; they are reported in bytes, as on
// Linux and the BSDs. PgFault counts every address-space fault (as_fault); PgMajFault counts
// the faults that needed I/O (maj_fault). Anonymous pages are the ones paged to and from swap; pgswapin and
// pgswapout only count whole processes swapped out.
func parseSunOSKstatVM(out string, pageSize uint64) (*SwapMemoryStat, error) {
	ret := &SwapMemoryStat{}
	found := false
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		parts := strings.Split(fields[0], ":")
		if len(parts) != 4 || parts[2] != "vm" {
			continue
		}
		var dst *uint64
		scale := pageSize
		switch parts[3] {
		case "anonpgin":
			dst = &ret.Sin
		case "anonpgout":
			dst = &ret.Sout
		case "pgpgin":
			dst = &ret.PgIn
		case "pgpgout":
			dst = &ret.PgOut
		case "as_fault":
			dst, scale = &ret.PgFault, 1
		case "maj_fault":
			dst, scale = &ret.PgMajFault, 1
		default:
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, err
		}
		*dst += v * scale
		found = true
	}
	if !found {
		return nil, errors.New("no vm kstats found")
	}
	return ret, nil
}

// sunosSwapTotals adds up swap(8) -l devices.
func sunosSwapTotals(devices []*SwapDevice) (total, free uint64) {
	for _, d := range devices {
		total += d.UsedBytes + d.FreeBytes
		free += d.FreeBytes
	}
	return total, free
}

// sunosNoSwapDevices reports whether `swap -l` said that no swap device exists.
func sunosNoSwapDevices(out string) bool {
	return strings.HasPrefix(strings.TrimSpace(out), "No swap devices configured")
}

// The blockSize as reported by `swap -l`. See https://docs.oracle.com/cd/E23824_01/html/821-1459/fsswap-52195.html
const blockSize = 512

// swap -l column indexes
const (
	swapNameCol = 0
	// devCol = 1
	// swaploCol = 2
	swapTotalBlocksCol = 3
	swapFreeBlocksCol  = 4
)

func parseSwapsCommandOutput(output string) ([]*SwapDevice, error) {
	// strings.Split always returns at least one line; empty output fails the header check.
	lines := strings.Split(output, "\n")

	// Check header headerFields are as expected.
	headerFields := strings.Fields(lines[0])
	if len(headerFields) < swapFreeBlocksCol {
		return nil, fmt.Errorf("couldn't parse %q: too few fields in header %q", swapCommand, lines[0])
	}
	if headerFields[swapNameCol] != "swapfile" {
		return nil, fmt.Errorf("couldn't parse %q: expected %q to be %q", swapCommand, headerFields[swapNameCol], "swapfile")
	}
	if headerFields[swapTotalBlocksCol] != "blocks" {
		return nil, fmt.Errorf("couldn't parse %q: expected %q to be %q", swapCommand, headerFields[swapTotalBlocksCol], "blocks")
	}
	if headerFields[swapFreeBlocksCol] != "free" {
		return nil, fmt.Errorf("couldn't parse %q: expected %q to be %q", swapCommand, headerFields[swapFreeBlocksCol], "free")
	}

	var swapDevices []*SwapDevice
	for _, line := range lines[1:] {
		if line == "" {
			continue // the terminal line is typically empty
		}
		fields := strings.Fields(line)
		if len(fields) < swapFreeBlocksCol {
			return nil, fmt.Errorf("couldn't parse %q: too few fields", swapCommand)
		}

		totalBlocks, err := strconv.ParseUint(fields[swapTotalBlocksCol], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("couldn't parse 'Size' column in %q: %w", swapCommand, err)
		}

		freeBlocks, err := strconv.ParseUint(fields[swapFreeBlocksCol], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("couldn't parse 'Used' column in %q: %w", swapCommand, err)
		}

		swapDevices = append(swapDevices, &SwapDevice{
			Name:      fields[swapNameCol],
			UsedBytes: (totalBlocks - freeBlocks) * blockSize,
			FreeBytes: freeBlocks * blockSize,
		})
	}

	return swapDevices, nil
}

var kstatMatch = regexp.MustCompile(`(\S+)\s+(\S*)`)

// sunosMemory gathers the VirtualMemory figures on illumos and Solaris. Tests replace the
// commands and the sysconf(3C) page counts with fakes.
type sunosMemory struct {
	run         sunosRunner
	swapPath    string
	pageSize    uint64
	physPages   func() (int64, error) // sysconf(_SC_PHYS_PAGES)
	avPhysPages func() (int64, error) // sysconf(_SC_AVPHYS_PAGES)
}

func (m sunosMemory) virtualMemory(ctx context.Context) (*VirtualMemoryStat, error) {
	result := &VirtualMemoryStat{}

	zoneName, err := m.zoneName(ctx)
	if err != nil {
		return nil, err
	}

	if zoneName == "global" {
		capacity, err := m.globalZoneMemoryCapacity(ctx)
		if err != nil {
			return nil, err
		}
		result.Total = capacity
		freemem, err := m.globalZoneFreeMemory(ctx)
		if err != nil {
			return nil, err
		}
		result.Available = freemem
		result.Free = freemem
		result.Used = result.Total - result.Free
	} else {
		capacity, err := m.zoneMemoryCapacity(ctx)
		if err != nil {
			return nil, err
		}
		result.Total = capacity
		available, err := m.zoneAvailableMemory()
		if err != nil {
			return nil, err
		}
		// Solaris may report the system's free memory to a capped zone, which can exceed the cap.
		result.Available = min(available, result.Total)
		result.Free = result.Available
		result.Used = result.Total - result.Available
	}
	if result.Total > 0 {
		result.UsedPercent = float64(result.Used) / float64(result.Total) * 100.0
	}

	// Swap is best effort: without it the memory figures above are still right.
	if devices, err := sunosSwapDevices(ctx, m.run, m.swapPath); err == nil {
		result.SwapTotal, result.SwapFree = sunosSwapTotals(devices)
	}

	return result, nil
}

func (m sunosMemory) zoneName(ctx context.Context) (string, error) {
	out, err := m.run(ctx, "zonename")
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(string(out)), nil
}

var globalZoneMemoryCapacityMatch = regexp.MustCompile(`[Mm]emory size: (\d+) Megabytes`)

func (m sunosMemory) globalZoneMemoryCapacity(ctx context.Context) (uint64, error) {
	out, err := m.run(ctx, "prtconf")
	if err != nil {
		return 0, err
	}

	match := globalZoneMemoryCapacityMatch.FindAllStringSubmatch(string(out), -1)
	if len(match) != 1 {
		return 0, errors.New("memory size not contained in output of prtconf")
	}

	totalMB, err := strconv.ParseUint(match[0][1], 10, 64)
	if err != nil {
		return 0, err
	}

	return totalMB * 1024 * 1024, nil
}

func (m sunosMemory) globalZoneFreeMemory(ctx context.Context) (uint64, error) {
	output, err := m.run(ctx, "pagesize")
	if err != nil {
		return 0, err
	}

	pagesize, err := strconv.ParseUint(strings.TrimSpace(string(output)), 10, 64)
	if err != nil {
		return 0, err
	}

	free, err := m.avPhysPages()
	if err != nil {
		return 0, err
	}

	return uint64(free) * pagesize, nil
}

// physicalMemory returns the physical memory this zone sees: sysconf(_SC_PHYS_PAGES) times
// the page size. In a non-global zone with a memory cap, illumos already bounds
// _SC_PHYS_PAGES by the cap.
func (m sunosMemory) physicalMemory() (uint64, error) {
	pages, err := m.physPages()
	if err != nil {
		return 0, err
	}
	return uint64(pages) * m.pageSize, nil
}

// zoneAvailableMemory returns sysconf(_SC_AVPHYS_PAGES) times the page size. In a capped
// non-global zone, illumos reports the cap minus the zone's resident memory there.
func (m sunosMemory) zoneAvailableMemory() (uint64, error) {
	pages, err := m.avPhysPages()
	if err != nil {
		return 0, err
	}
	return uint64(pages) * m.pageSize, nil
}

// zoneMemoryCapacity returns the memory size of a non-global zone: its capped-memory
// physical cap (the physcap kstat, in bytes), bounded by the physical memory the zone sees.
// An uncapped zone has no limit, so it gets physical memory: physcap is then 0, or on OmniOS
// a huge sentinel (17592186040320), and systems without the physcap kstat have no cap to
// report.
func (m sunosMemory) zoneMemoryCapacity(ctx context.Context) (uint64, error) {
	phys, err := m.physicalMemory()
	if err != nil {
		return 0, err
	}

	out, err := m.run(ctx, "kstat", "-p", "-c", "zone_memory_cap", "memory_cap:*:*:physcap")
	if err != nil {
		return phys, nil
	}

	kstats := kstatMatch.FindAllStringSubmatch(string(out), -1)
	if len(kstats) == 0 {
		return phys, nil
	}
	if len(kstats) != 1 {
		return 0, fmt.Errorf("expected 1 kstat, found %d", len(kstats))
	}

	physcap, err := strconv.ParseUint(kstats[0][2], 10, 64)
	if err != nil {
		return 0, err
	}
	if physcap == 0 || physcap > phys {
		return phys, nil
	}
	return physcap, nil
}
