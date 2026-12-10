// SPDX-License-Identifier: BSD-3-Clause
package mem

import (
	"errors"
	"strconv"
	"strings"
)

// parseSunOSKstatVM sums the per-CPU vm kstats from `kstat -p cpu:::vm` (illumos and
// Solaris). Swap and paging counters are in pages, as on the BSDs. PgFault counts every
// address-space fault (as_fault); PgMajFault counts the faults that needed I/O (maj_fault).
func parseSunOSKstatVM(out string) (*SwapMemoryStat, error) {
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
		switch parts[3] {
		case "pgswapin":
			dst = &ret.Sin
		case "pgswapout":
			dst = &ret.Sout
		case "pgpgin":
			dst = &ret.PgIn
		case "pgpgout":
			dst = &ret.PgOut
		case "as_fault":
			dst = &ret.PgFault
		case "maj_fault":
			dst = &ret.PgMajFault
		default:
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return nil, err
		}
		*dst += v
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
