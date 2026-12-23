// SPDX-License-Identifier: BSD-3-Clause
//go:build openbsd || netbsd

package mem

// uvmSwap holds the UVM (OpenBSD and NetBSD) swap and paging counters that
// gopsutil reports. Every value is in pages, except the fault count.
type uvmSwap struct {
	pageSize  uint64 // bytes per page
	swPages   uint64 // swap pages configured
	swInUse   uint64 // swap pages in use
	swOnly    uint64 // swap pages in use whose page is not also in RAM
	pgSwapIn  uint64 // pages swapped in
	pgSwapOut uint64 // pages swapped out
	faults    uint64 // page faults
	majFaults uint64 // page faults that waited for a pager
}

// swapMemoryStat converts the counters to a SwapMemoryStat.
// UVM keeps no count of vnode pages paged in or out, so PgIn and PgOut stay 0.
func (u uvmSwap) swapMemoryStat() *SwapMemoryStat {
	s := &SwapMemoryStat{
		Total:      u.swPages * u.pageSize,
		Used:       u.swInUse * u.pageSize,
		Sin:        u.pgSwapIn * u.pageSize,
		Sout:       u.pgSwapOut * u.pageSize,
		PgFault:    u.faults,
		PgMajFault: u.majFaults,
	}
	s.Free = s.Total - s.Used
	if s.Total != 0 {
		s.UsedPercent = float64(s.Used) / float64(s.Total) * 100
	}
	return s
}

// applyTo sets the swap fields of a VirtualMemoryStat.
func (u uvmSwap) applyTo(v *VirtualMemoryStat) {
	v.SwapTotal = u.swPages * u.pageSize
	v.SwapFree = (u.swPages - u.swInUse) * u.pageSize
	// Swap pages in use whose page is also in RAM: the same meaning as
	// Linux's SwapCached. UVM updates swpgonly apart from swpginuse, so a
	// read can briefly see it larger; report 0 then instead of wrapping.
	if u.swInUse > u.swOnly {
		v.SwapCached = (u.swInUse - u.swOnly) * u.pageSize
	}
}
